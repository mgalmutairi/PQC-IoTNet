"""Merge three completed full runs; never overwrite output."""
import argparse,csv
from pathlib import Path
from collections import Counter
p=argparse.ArgumentParser(); p.add_argument('directories',nargs=3,type=Path); p.add_argument('--output',required=True,type=Path); a=p.parse_args()
expected={'ECC-P256':('23','TLSv1.3','0x1302'),'RSA-2048':('','TLSv1.2','0x009d'),'ML-KEM-768':('513','TLSv1.3','0x1302')}
rows=[]; schema=None
for d in a.directories:
    if not (d/'COMPLETE.txt').is_file(): raise SystemExit(f'Incomplete run: {d}')
    with (d/'scenario_results_manual_v2.csv').open(newline='') as f:
        r=csv.DictReader(f); batch=list(r)
        if schema is None: schema=r.fieldnames
        if schema!=r.fieldnames: raise SystemExit('CSV schemas differ')
    if len(batch)!=1000 or len({x['algorithm'] for x in batch})!=1: raise SystemExit(f'Not a full single-algorithm run: {d}')
    rows.extend(batch)
keys=Counter((r['algorithm'],int(r['latency_ms']),int(r['packet_loss_percent']),int(r['run_number'])) for r in rows)
want={(alg,l,k,i) for alg in expected for l in [0,50,100,300,500] for k in [0,2,5,10] for i in range(1,51)}
if set(keys)!=want or any(v!=1 for v in keys.values()): raise SystemExit('Missing or duplicate trial identifiers')
for r in rows:
    if r['policy_error'] or r['verification_status'] in ('wrong_negotiation','ambiguous_capture'): raise SystemExit('Policy violation')
    if r['was_successful']=='1' and r['negotiation_verified']!='1': raise SystemExit('Unverified successful trial')
    if r['negotiation_verified']=='1' and (r['actual_group_id'],r['wire_tls_version'],r['wire_cipher_id'].lower())!=expected[r['algorithm']]: raise SystemExit('Wrong wire selection')
with a.output.open('x',newline='') as f:
    w=csv.DictWriter(f,fieldnames=schema); w.writeheader(); w.writerows(rows)
print(f'Merged {len(rows)} trials; successful={sum(r["was_successful"]=="1" for r in rows)}; output={a.output}')
