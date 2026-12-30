// Independent fixed-response TCP peer with the same wire fixtures.
const net = require('node:net');
const mode=process.argv[2];
const wires={
 ordinary:'HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nhello, world!',
 nginx:'HTTP/1.1 200 OK\r\nServer: nginx\r\nDate: Wed, 30 Dec 2026 19:40:00 GMT\r\nContent-Type: text/plain\r\nContent-Length: 13\r\nConnection: keep-alive\r\n\r\nhello, world!',
 ignored:"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Disposition: inline\r\nContent-Security-Policy: default-src 'self'\r\nCache-Control: no-cache\r\nConnection-Token: text\r\nTransfer-Encoding-Info: text\r\nTrailer: text\r\nContent-Length: 13\r\n\r\nhello, world!",
 other:'HTTP/1.1 200 OK\r\nX-Field: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\nContent-Length: 13\r\n\r\nhello, world!'};
const response=Buffer.from(wires[mode]);const end=Buffer.from('\r\n\r\n');
const server=net.createServer(socket=>{socket.setNoDelay(true);let pending=Buffer.alloc(0), count=0;socket.on('data',data=>{pending=pending.length?Buffer.concat([pending,data]):data;for(;;){const p=pending.indexOf(end);if(p<0){if(pending.length>16384)throw Error('long header');break;}const head=pending.subarray(0,p+4).toString('ascii');if(!head.startsWith('GET / HTTP/1.1\r\n'))throw Error('request header');pending=pending.subarray(p+4);socket.write(response);count++;}});socket.on('end',()=>{if(pending.length)throw Error('partial request');});socket.on('error',e=>{throw e;});socket.on('close',()=>console.error(JSON.stringify({served:count})));});
server.listen(0,'127.0.0.1',()=>console.log(JSON.stringify({port:server.address().port,wire_bytes:response.length})));
