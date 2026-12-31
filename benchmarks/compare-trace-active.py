#!/usr/bin/env python3
"""Alternate callback replay binaries, recording completion and full-loop CPU."""
import argparse
import json
import random
import statistics
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('base')
    parser.add_argument('cand')
    parser.add_argument('--rows', type=int, default=524288)
    parser.add_argument('--pairs', type=int, default=8)
    parser.add_argument('--reverse', action='store_true')
    parser.add_argument('--seed', type=int, default=123)
    parser.add_argument('--cases', nargs='+', default=['64x1', '1024x1', '1x128', '8x8', '1x128r'])
    args = parser.parse_args()
    for case in args.cases:
        conns, streams = case.rstrip('r').split('x')
        reverse = case.endswith('r')
        changes = []
        starts = [(i % 2 == 0) ^ args.reverse for i in range(args.pairs)]
        random.Random(args.seed).shuffle(starts)
        for pair, base_first in enumerate(starts):
            order = ['base', 'cand'] if base_first else ['cand', 'base']
            results = {}
            for variant in order:
                result = subprocess.run(['taskset', '-c', '6', getattr(args, variant),
                                         conns, streams, 'reverse' if reverse else 'forward',
                                         str(args.rows)], check=True, capture_output=True, text=True)
                samples = [list(map(float, row.split(','))) for row in result.stdout.splitlines()]
                assert len(samples) == 5
                results[variant] = dict(samples=samples,
                                        median=[statistics.median(x) for x in zip(*samples)])
            change = [100 * (c / b - 1) for c, b in zip(results['cand']['median'], results['base']['median'])]
            changes.append(change)
            print(json.dumps(dict(case=case, pair=pair, order=order, results=results, change=change)), flush=True)
        print(json.dumps(dict(case=case, median=[statistics.median(x) for x in zip(*changes)], pairs=changes)), flush=True)


if __name__ == '__main__':
    main()
