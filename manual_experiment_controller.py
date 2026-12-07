"""Run verified experiment batches against a manually started broker; run as the normal laboratory user."""
import argparse
import csv
import datetime
import getpass
import os
from pathlib import Path
import random
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from verify_tls import audit, read_capture, FIELDS

ROOT=Path(__file__).resolve().parent
PROFILES={'ECC-P256':'openssl_ecc.cnf','RSA-2048':'openssl_rsa.cnf','ML-KEM-768':'openssl_mlkem768.cnf'}
PORT=8883

def cmd(args, **kwargs): return subprocess.run(args,check=True,**kwargs)
def qdisc(): return cmd(['tc','qdisc','show','dev','lo'],capture_output=True,text=True).stdout.strip()
def clean_qdisc():
    if not all(line.startswith('qdisc noqueue ') for line in qdisc().splitlines()):
        raise RuntimeError('Loopback already has a custom qdisc. Refusing to replace it: '+qdisc())
def wait_log(proc, path, token, seconds=12):
    deadline=time.monotonic()+seconds
    while time.monotonic()<deadline:
        if proc.poll() is not None: raise RuntimeError(f'Process exited: {path.read_text(errors="replace")}')
        if token in path.read_text(errors='replace'): return
        time.sleep(.1)
    raise RuntimeError(f'Process did not become ready: {path}')
def stop(proc, sig=signal.SIGTERM):
    if proc and proc.poll() is None:
        proc.send_signal(sig)
        try: proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill(); proc.wait(); raise RuntimeError('Process did not stop gracefully')
def append_rows(path, rows):
    if not rows: return
    new=not path.exists()
    with path.open('a',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));
        if new: w.writeheader()
        w.writerows(rows); f.flush(); os.fsync(f.fileno())
def env_for(path):
    env=os.environ.copy(); env['OPENSSL_CONF']=str(path); env.setdefault('OPENSSL_MODULES',str(ROOT/'.pqc-deps/install/lib/ossl-modules'))
    lib=str(ROOT/'.pqc-deps/install/lib'); env['LD_LIBRARY_PATH']=lib+(':'+env['LD_LIBRARY_PATH'] if env.get('LD_LIBRARY_PATH') else '')
    return env

def main():
    p=argparse.ArgumentParser(); p.add_argument('algorithm',choices=PROFILES); p.add_argument('mode',choices=['check','pilot','stress','full']); p.add_argument('--seed',type=int,default=768); p.add_argument('--timeout',type=float,default=10); p.add_argument('--first-port',type=int,default=None); a=p.parse_args()
    if os.geteuid()==0: raise SystemExit('Use your normal user, not sudo bash. Only tcpdump/tc use sudo.')
    if a.timeout<=0: p.error('timeout must be positive')
    for tool in ['mosquitto','openssl','tshark','tcpdump','tc','sudo','ss']:
        if not shutil.which(tool): raise SystemExit(f'Missing command: {tool}')
    for name in list(PROFILES.values())+['broker_cert.pem','broker_key.pem','mosquitto.conf','mosquitto_rsa.conf','venv/bin/python']:
        if not (ROOT/name).is_file(): raise SystemExit(f'Missing {name}')
    clean_qdisc()
    if not cmd(['ss','-H','-ltn','sport = :8883'],capture_output=True,text=True).stdout.strip():
        raise SystemExit('Start the matching Mosquitto broker in Terminal 1 first.')
    fields=cmd(['tshark','-G','fields'],capture_output=True,text=True).stdout
    available={line.split('\t')[2] for line in fields.splitlines() if line.startswith('F\t')}
    if set(FIELDS)-available: raise SystemExit('Missing tshark fields: '+str(set(FIELDS)-available))
    cmd(['sudo','-v'])
    stamp=datetime.datetime.now().strftime('%Y%m%d_%H%M%S_%f'); out=ROOT/'results_manual_v2'/f'{a.algorithm}_{a.mode}_{stamp}'; out.mkdir(parents=True,mode=0o700)
    print('Results directory:',out,flush=True)
    scenarios=[(0,0)] if a.mode in ('check','pilot') else [(0,0),(100,2),(500,10)] if a.mode=='stress' else [(l,k) for l in [0,50,100,300,500] for k in [0,2,5,10]]
    reps={'check':1,'pilot':10,'stress':10,'full':50}[a.mode]; total=len(scenarios)*reps
    first=a.first_port if a.first_port is not None else random.SystemRandom().randint(12000,26000-total)
    if first<1024 or first+total>65535 or first<=PORT<first+total: p.error('invalid client port range')
    configdir=out/'configs'; configdir.mkdir()
    for algorithm,name in [(a.algorithm,PROFILES[a.algorithm])]:
        shutil.copyfile(ROOT/name,configdir/name)
        broker_conf=ROOT/('mosquitto_rsa.conf' if algorithm=='RSA-2048' else 'mosquitto.conf')
        shutil.copyfile(broker_conf,configdir/broker_conf.name)
    (out/'run_settings.txt').write_text(f'algorithm={a.algorithm}\nmode={a.mode}\nseed={a.seed}\nfirst_client_port={first}\nexpected_trials={total}\nconnect_timeout={a.timeout}\nconnack_timeout={a.timeout}\n')
    # Validate OpenSSL configuration and actual certificate before changing the network.
    for algorithm,name in [(a.algorithm,PROFILES[a.algorithm])]:
        env=env_for(configdir/name)
        r=cmd(['openssl','list','-providers','-verbose'],env=env,capture_output=True,text=True)
        (out/f'{algorithm}_providers.txt').write_text(r.stdout+r.stderr)
        if 'oqsprovider' not in r.stdout: raise RuntimeError('OQS Provider not active for '+algorithm)
    with (out/'environment.txt').open('w') as f:
        for command in [['uname','-a'],['openssl','version','-a'],['tc','-V'],[str(ROOT/'venv/bin/python'),'--version'],[str(ROOT/'venv/bin/python'),'-m','pip','show','paho-mqtt','psutil']]:
            subprocess.run(command,stdout=f,stderr=subprocess.STDOUT,check=True)
        f.write(cmd(['openssl','x509','-in',str(ROOT/'broker_cert.pem'),'-noout','-fingerprint','-sha256'],capture_output=True,text=True).stdout)
    keep_stop=threading.Event()
    def keepalive():
        while not keep_stop.wait(45): subprocess.run(['sudo','-n','-v'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    keeper=threading.Thread(target=keepalive,daemon=True); keeper.start()
    rng=random.Random(a.seed); scenarios=list(scenarios); rng.shuffle(scenarios); scenarios.sort(key=lambda pair: pair != (0,0)); index=0; verified_count=0; failures=0
    active_qdisc=False
    try:
        for latency,loss in scenarios:
            order=[a.algorithm]
            for algorithm in order:
                clean_qdisc(); cmd(['sudo','-v']); name=PROFILES[algorithm]; env=env_for(configdir/name)
                batch=out/f'{latency}ms_{loss}loss_{algorithm}'; batch.mkdir(); capture=None; worker_status=None
                raw=batch/'raw.csv'; pcap=batch/'traffic.pcap'; caplog=batch/'capture.log'
                try:
                    if not cmd(['ss','-H','-ltn','sport = :8883'],capture_output=True,text=True).stdout.strip():
                        raise RuntimeError('Manual broker is no longer listening')
                    if latency or loss:
                        cmd(['sudo','-n','tc','qdisc','add','dev','lo','root','netem','delay',f'{latency}ms','loss',f'{loss}%']); active_qdisc=True
                    (batch/'qdisc.txt').write_text(qdisc()+'\n')
                    with caplog.open('w') as log:
                        capture=subprocess.Popen(['sudo','-n','sh','-c','echo $$ > "$1"; shift; exec tcpdump "$@"','capture',str(batch/'capture.pid'),'-i','lo','-s','0','-U','-Z',getpass.getuser(),'-w',str(pcap),'tcp port 8883'],stdout=log,stderr=subprocess.STDOUT)
                        wait_log(capture,caplog,'listening on')
                    worker_status=subprocess.run([str(ROOT/'venv/bin/python'),str(ROOT/'handshake_cpu_memory_full_v2.py'),'--algorithm',algorithm,'--cert',str(ROOT/'broker_cert.pem'),'--latency',str(latency),'--loss',str(loss),'--runs',str(reps),'--first-port',str(first+index),'--timeout',str(a.timeout),'--output',str(raw)],env=env,cwd=ROOT).returncode
                    time.sleep(1.1)
                    if not cmd(['ss','-H','-ltn','sport = :8883'],capture_output=True,text=True).stdout.strip():
                        raise RuntimeError('Manual broker stopped during batch; inspect Terminal 1')
                finally:
                    try:
                        if capture and capture.poll() is None:
                            pidfile=batch/'capture.pid'
                            if pidfile.exists():
                                pid=int(pidfile.read_text().strip())
                                try: os.kill(pid,signal.SIGINT)
                                except PermissionError: cmd(['sudo','-n','kill','-INT',str(pid)])
                                except ProcessLookupError: pass
                                capture.wait(timeout=20)
                            else: stop(capture,signal.SIGINT)
                    finally:
                        # Broker is manually managed; never stop it.
                        if active_qdisc:
                            cmd(['sudo','tc','qdisc','del','dev','lo','root']); active_qdisc=False
                if not raw.exists(): raise RuntimeError(f'No trial output: {batch}')
                with raw.open(newline='') as f: rows=list(csv.DictReader(f))
                if not rows: raise RuntimeError(f'No trial rows: {batch}')
                capture_text=caplog.read_text(errors='replace')
                drops=re.search(r'(\d+) packets dropped by kernel',capture_text)
                if not drops or int(drops.group(1))!=0: raise RuntimeError('Capture integrity check failed; inspect '+str(caplog))
                found,cke=read_capture(pcap,PORT)
                audited=[audit(row,found,cke) for row in rows]
                append_rows(batch/'verified.csv',audited); append_rows(out/'scenario_results_manual_v2.csv',audited)
                index+=len(rows); verified_count+=sum(int(r['negotiation_verified']) for r in audited); failures+=sum(int(r['was_successful'])==0 for r in audited)
                unexpected=set(found)-{int(r['client_port']) for r in rows}
                bad=[r for r in audited if r['policy_error'] or 'Address already in use' in r['error_msg'] or r['verification_status'] in ('wrong_negotiation','ambiguous_capture') or (int(r['was_successful']) and not int(r['negotiation_verified']))]
                # Failures with no ServerHello are legitimate impairment outcomes, not a verified algorithm negotiation.
                if worker_status or len(rows)!=reps or unexpected or bad: raise RuntimeError(f'Batch validation failed; inspect {batch}')
                if latency==0 and loss==0 and any(not int(r['was_successful']) for r in audited): raise RuntimeError('Baseline MQTT connection failed; inspect '+str(batch))
                print(f'Completed {index}/{total}; verified selections={verified_count}; failed connections={failures}',flush=True)
        (out/'COMPLETE.txt').write_text(f'rows={index}\nverified_selections={verified_count}\nfailed_connections={failures}\n')
        print('COMPLETE:',out/'scenario_results_manual_v2.csv',flush=True)
    finally:
        try:
            if active_qdisc: cmd(['sudo','tc','qdisc','del','dev','lo','root'])
        finally: keep_stop.set(); keeper.join()

if __name__=='__main__': main()
