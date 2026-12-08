"""Exercise the public-endpoint gate without depending on public servers."""
import json
import http.server
import shutil
import threading
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).with_name('interop.sh').resolve()


class InteropTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.log = self.root / 'curl.jsonl'
        self.state = self.root / 'shb-count'
        self.endpoint = self.root / 'endpoints'
        self.endpoint.write_text('h3|https://example.test/|test\n')
        self.env = dict(os.environ, SHB=str(self.root / 'shb'), CURL=str(self.root / 'curl'),
                        INTEROP_ENDPOINTS_FILE=str(self.endpoint), CURL_LOG=str(self.log),
                        SHB_COUNT=str(self.state), PATH=str(self.root)+os.pathsep+os.environ['PATH'])
        for name, source in {
            'sleep': '#!/bin/sh\nexit 0\n',
            'shb': '''#!/usr/bin/env python3
import json, os, pathlib, sys
p=pathlib.Path(os.environ['SHB_COUNT']); n=int(p.read_text())+1 if p.exists() else 1;p.write_text(str(n))
mode=os.environ.get('SHB_MODE','fail')
if mode=='crash': sys.exit(101)
if mode=='timeout': sys.exit(124)
if mode=='malformed': print('{broken');sys.exit(0)
ok=mode in ['ok','interim'] or (mode=='retry' and n==2)
code='103' if mode=='interim' else '403'
print(json.dumps({'requests':{'ok':int(ok),'connectErrors':0},'statusCodes':{code:1} if ok else {}}))
''',
            'curl': '''#!/usr/bin/env python3
import json, os, sys
if '--version' in sys.argv:
 print('curl reference\\nFeatures: HTTP2'+(' HTTP3' if os.environ.get('CURL_H3','1')=='1' else ''));sys.exit(0)
with open(os.environ['CURL_LOG'],'a') as f:f.write(json.dumps(sys.argv[1:])+'\\n')
print(os.environ.get('CURL_RESULT','200 3'))
sys.exit(int(os.environ.get('CURL_RC','0')))
''',
        }.items():
            p = self.root / name
            p.write_text(source)
            p.chmod(0o755)

    def run_case(self, expected, **env):
        result = subprocess.run(['bash', str(SCRIPT)], env=dict(self.env, **env),
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, expected, result.stdout+result.stderr)
        return result.stdout

    def curl_args(self):
        return [json.loads(x) for x in self.log.read_text().splitlines()] if self.log.exists() else []

    def test_success_does_not_call_curl(self):
        self.run_case(0, SHB_MODE='ok')
        self.assertEqual(self.curl_args(), [])

    def test_successful_shb_retry_does_not_call_curl(self):
        self.run_case(0, SHB_MODE='retry')
        self.assertEqual(self.state.read_text(), '2')
        self.assertEqual(self.curl_args(), [])

    def test_curl_transport_failure_is_nonfatal_and_visible(self):
        for code in [6, 7, 8, 16, 18, 28, 35, 52, 55, 56, 92, 95, 96]:
            with self.subTest(code=code):
                out = self.run_case(0, CURL_RC=str(code), CURL_RESULT='000 0')
                self.assertIn('0 passed, 1 also failed in curl, 0 failed', out)
        self.assertEqual(self.curl_args()[0][1], '--http3-only')

    def test_curl_success_leaves_shb_failure_fatal(self):
        for status in ['200', '302', '403', '500']:
            with self.subTest(status=status):
                self.run_case(1, CURL_RESULT=status+' 3')

    def test_missing_http3_support_cannot_excuse_failure(self):
        self.assertIn('curl lacks HTTP/3', self.run_case(1, CURL_H3='0'))
        self.assertEqual(self.curl_args(), [])

    def test_protocol_fallback_is_inconclusive(self):
        self.assertIn('wrong protocol', self.run_case(1, CURL_RESULT='200 2'))

    def test_no_final_status_is_inconclusive(self):
        for result in ['103 3', '000 3', 'garbage']:
            with self.subTest(result=result):
                self.run_case(1, CURL_RESULT=result)

    def test_local_curl_errors_are_not_remote_failures(self):
        for code in [2, 3, 4, 23, 27, 60, 124, 125, 127, 139]:
            with self.subTest(code=code):
                self.run_case(1, CURL_RC=str(code))

    def test_shb_bugs_are_never_excused(self):
        for mode in ['crash', 'malformed', 'interim']:
            with self.subTest(mode=mode):
                self.run_case(1, SHB_MODE=mode, CURL_RC='28')
        self.assertEqual(self.curl_args(), [])

    def test_shb_timeout_can_be_reproduced(self):
        self.run_case(0, SHB_MODE='timeout', CURL_RC='28')

    def test_request_and_protocol_are_preserved(self):
        self.endpoint.write_text("h2|https://example.test/post|test|-m POST -H 'expect: 100-continue' -d '@literal body'\n")
        self.run_case(1, CURL_RESULT='200 2')
        args = self.curl_args()[0]
        self.assertIn('--http2-prior-knowledge', args)
        self.assertEqual(args[-7:], ['--request', 'POST', '--header', 'expect: 100-continue', '--data-raw', '@literal body', 'https://example.test/post'])
        for required in ['--insecure', '--noproxy', '--max-time', '--connect-timeout']:
            self.assertIn(required, args)
        for forbidden in ['--location', '--fail', '--http3']:
            self.assertNotIn(forbidden, args)

    def test_http1_final_response_is_success_for_curl(self):
        self.endpoint.write_text('h1|http://example.test/|test\n')
        self.run_case(1, CURL_RESULT='404 1.1')
        self.assertIn('--http1.1', self.curl_args()[0])

    def test_unmapped_arguments_do_not_change_the_request_silently(self):
        self.endpoint.write_text('h3|https://example.test/|test|--unknown x\n')
        self.assertIn('unmapped shb option', self.run_case(1))
        self.assertEqual(self.curl_args(), [])

    def test_real_curl_final_status_and_partial_body(self):
        curl = shutil.which('curl')
        if not curl:
            self.skipTest('curl not installed')
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(503)
                self.send_header('Content-Length', '10' if self.path == '/partial' else '2')
                self.end_headers()
                self.wfile.write(b'ok')
            def log_message(self, *_):
                pass
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for path, expected in [('/', 1), ('/partial', 0)]:
                with self.subTest(path=path):
                    self.endpoint.write_text(f'h1|http://127.0.0.1:{server.server_port}{path}|local peer\n')
                    self.run_case(expected, CURL=curl)
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


if __name__ == '__main__':
    unittest.main()
