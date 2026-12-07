"""Worker: run one algorithm/scenario batch in a fresh OpenSSL process."""
import argparse
import csv
import hashlib
import os
import ssl
import threading
import time
from pathlib import Path
import paho.mqtt.client as mqtt
import psutil

PROFILES = {
    'ECC-P256': ('TLSv1.3','TLS_AES_256_GCM_SHA384'),
    'RSA-2048': ('TLSv1.2','AES256-GCM-SHA384'),
    'ML-KEM-768': ('TLSv1.3','TLS_AES_256_GCM_SHA384'),
}

def run_single_trial(algorithm, cert, port, client_port, timeout):
    version, cipher = PROFILES[algorithm]
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2 if version == 'TLSv1.2' else ssl.TLSVersion.TLSv1_3
    context.check_hostname = False  # Same lab certificate policy for every profile.
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(cafile=str(cert))
    if algorithm == 'RSA-2048': context.set_ciphers(cipher)
    # TLS 1.3 group/cipher are restricted by OPENSSL_CONF before process startup.
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, protocol=mqtt.MQTTv311, reconnect_on_failure=False)
    client.connect_timeout = timeout
    client.tls_set_context(context)
    client.tls_insecure_set(True)  # Hostname only; CA and exact certificate pin still checked.
    done = threading.Event(); sample_stop=threading.Event(); result={}; process=psutil.Process()
    def on_connect(client, userdata, flags, reason_code, properties):
        result['connack'] = str(reason_code)
        result['connack_time'] = time.monotonic()
        result['accepted'] = reason_code == 0
        done.set()
    client.on_connect = on_connect
    mem_before=process.memory_info().rss; peak=[mem_before]
    def sampler():
        while not sample_stop.wait(.01): peak[0]=max(peak[0],process.memory_info().rss)
    sampling=threading.Thread(target=sampler,daemon=True); sampling.start()
    actual_version=''; actual_cipher=''; peer_hash=''; reused=''; error='None'; successful=0; policy_error=''; elapsed=0
    expected_hash=hashlib.sha256(ssl.PEM_cert_to_DER_cert(Path(cert).read_text())).hexdigest()
    cpu_before=process.cpu_times(); net_before=psutil.net_io_counters(pernic=True)['lo']; start=time.monotonic()
    try:
        client.connect('127.0.0.1',port,60,bind_address='127.0.0.1',bind_port=client_port)
        sock=client.socket()
        if not isinstance(sock,ssl.SSLSocket): raise RuntimeError('Expected TLS socket')
        actual_version=sock.version(); actual_cipher=sock.cipher()[0]; reused=int(sock.session_reused)
        peer_hash=hashlib.sha256(sock.getpeercert(binary_form=True)).hexdigest()
        if (actual_version,actual_cipher,reused,peer_hash)!=(version,cipher,0,expected_hash):
            policy_error='Unexpected TLS version/cipher/certificate or resumed session'
            raise RuntimeError(policy_error)
        client.loop_start()
        if not done.wait(timeout): raise TimeoutError('MQTT CONNACK timeout')
        if not result['accepted']: raise RuntimeError('MQTT rejected: '+result['connack'])
        elapsed=(result['connack_time']-start)*1000; successful=1
    except Exception as exc: error=f'{type(exc).__name__}: {exc}'
    finally:
        end=time.monotonic(); cpu_after=process.cpu_times(); net_after=psutil.net_io_counters(pernic=True)['lo']
        peak[0]=max(peak[0],process.memory_info().rss); sample_stop.set(); sampling.join()
        try: client.disconnect()
        finally: client.loop_stop()
    return dict(handshake_time_ms=elapsed if successful else 0,
        attempt_time_ms=(end-start)*1000,
        cpu_time_ms=((cpu_after.user-cpu_before.user)+(cpu_after.system-cpu_before.system))*1000,
        memory_peak_mb=peak[0]/1048576,memory_delta_mb=(peak[0]-mem_before)/1048576,
        bytes_transmitted=(net_after.bytes_sent-net_before.bytes_sent)+(net_after.bytes_recv-net_before.bytes_recv),
        was_successful=successful,error_msg=error,client_port=client_port,actual_tls_version=actual_version,
        actual_cipher_suite=actual_cipher,session_reused=reused,peer_cert_sha256=peer_hash,policy_error=policy_error)

if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('--algorithm',choices=PROFILES,required=True); p.add_argument('--cert',required=True); p.add_argument('--port',type=int,default=8883); p.add_argument('--first-port',type=int,required=True); p.add_argument('--latency',type=int,required=True); p.add_argument('--loss',type=int,required=True); p.add_argument('--runs',type=int,required=True); p.add_argument('--timeout',type=float,default=10); p.add_argument('--output',required=True); a=p.parse_args()
    print('Python OpenSSL:',ssl.OPENSSL_VERSION,'configuration:',os.environ.get('OPENSSL_CONF'),flush=True)
    with open(a.output,'x',newline='') as f:
        writer=None
        for i in range(a.runs):
            row=dict(algorithm=a.algorithm,latency_ms=a.latency,packet_loss_percent=a.loss,run_number=i+1,**run_single_trial(a.algorithm,a.cert,a.port,a.first_port+i,a.timeout))
            if writer is None: writer=csv.DictWriter(f,fieldnames=list(row)); writer.writeheader()
            writer.writerow(row); f.flush()
            print(f'{a.algorithm} {a.latency}ms/{a.loss}% {i+1}/{a.runs}: '+(f"{row['handshake_time_ms']:.2f} ms" if row['was_successful'] else row['error_msg']),flush=True)
            if row['policy_error']: raise SystemExit('TLS policy violation; stopping batch')
            time.sleep(.1)
