"""Independent capture audit; no TLS secrets are required."""
import argparse
import csv
import subprocess
from collections import defaultdict

HRR = 'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c'
EXPECTED = {'ECC-P256': (772, 0x1302, 23), 'RSA-2048': (771, 0x009d, None), 'ML-KEM-768': (772, 0x1302, 513)}
FIELDS = ['tcp.stream', 'tcp.srcport', 'tcp.dstport', 'tls.handshake.version', 'tls.handshake.extensions.supported_version', 'tls.handshake.ciphersuite', 'tls.handshake.extensions_key_share_group', 'tls.handshake.random']

def number(s):
    return int(s, 16) if s.lower().startswith('0x') else int(s) if s else None

def read_capture(path, port=8883):
    cmd = ['tshark','-n','-2','-o','tcp.reassemble_out_of_order:TRUE','-r',str(path),'-d',f'tcp.port=={port},tls','-Y',f'tcp.srcport == {port} && tls.handshake.type == 2','-T','fields','-E','occurrence=f']
    for field in FIELDS: cmd += ['-e',field]
    result = subprocess.run(cmd, check=True, capture_output=True, text=True)
    found = defaultdict(set)
    for line in result.stdout.splitlines():
        stream, src, dst, legacy, supported, cipher, group, random = line.split('\t')
        if random.replace(':','').lower() == HRR: continue
        found[int(dst)].add((int(stream),number(supported or legacy),number(cipher),number(group)))
    # RSA full handshake corroboration: client key exchange in the same stream.
    cmd = ['tshark','-n','-2','-o','tcp.reassemble_out_of_order:TRUE','-r',str(path),'-d',f'tcp.port=={port},tls','-Y',f'tcp.dstport == {port} && tls.handshake.type == 16','-T','fields','-e','tcp.stream']
    cke = {int(x) for x in subprocess.run(cmd, check=True, capture_output=True,text=True).stdout.splitlines() if x}
    return found, cke

def audit(row, found, cke):
    expected = EXPECTED[row['algorithm']]
    matches = found.get(int(row['client_port']), set())
    success = int(row['was_successful']) == 1
    out = dict(row, expected_group_id=expected[2] if expected[2] is not None else '', actual_group_id='', wire_tls_version='', wire_cipher_id='', tcp_stream='', negotiation_verified=0, verification_status='')
    if not matches:
        out['verification_status'] = 'missing_server_hello' if success else 'no_server_hello_on_failed_trial'
    elif len(matches) != 1:
        out['verification_status'] = 'ambiguous_capture'
    else:
        stream, version, cipher, group = next(iter(matches))
        out.update(tcp_stream=stream, actual_group_id=group if group is not None else '', wire_tls_version={771:'TLSv1.2',772:'TLSv1.3'}.get(version,str(version)),wire_cipher_id=f'0x{cipher:04x}' if cipher is not None else '')
        if (version,cipher,group) != expected:
            out['verification_status'] = 'wrong_negotiation'
        elif expected[2] is None and stream not in cke:
            out['verification_status'] = 'missing_rsa_client_key_exchange'
        else:
            out['negotiation_verified'] = 1
            out['verification_status'] = 'verified' if success else 'verified_group_but_connection_failed'
    return out

if __name__ == '__main__':
    p=argparse.ArgumentParser(); p.add_argument('capture'); p.add_argument('raw_csv'); p.add_argument('output_csv'); a=p.parse_args()
    found,cke=read_capture(a.capture)
    with open(a.raw_csv,newline='') as f: rows=[audit(r,found,cke) for r in csv.DictReader(f)]
    if not rows: raise SystemExit('No rows to audit')
    with open(a.output_csv,'x',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
