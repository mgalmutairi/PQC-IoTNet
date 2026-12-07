import zipfile,struct,csv,io,collections,re,sys
import pandas as pd
from pathlib import Path
output = Path(sys.argv[2]) if len(sys.argv)>2 else Path("audit_output")
output.mkdir(parents=True,exist_ok=True)
Z=zipfile.ZipFile(sys.argv[1]); out=[]; logs=[]
def packets(b):
 e='<' if b[:4] in (b'\xd4\xc3\xb2\xa1',b'\x4d\x3c\xb2\xa1') else '>'; scale=1e9 if b[:4] in (b'\x4d\x3c\xb2\xa1',b'\xa1\xb2\x3c\x4d') else 1e6
 assert struct.unpack_from(e+'I',b,20)[0]==1
 pos=24
 while pos<len(b):
  s,u,n,w=struct.unpack_from(e+'IIII',b,pos); pos+=16; d=b[pos:pos+n]; pos+=n
  assert n==w
  if d[12:14]!=b'\x08\x00': continue
  ip=d[14:]; h=(ip[0]&15)*4
  if ip[9]!=6:continue
  t=ip[h:struct.unpack_from('!H',ip,2)[0]]; a,bp,seq,ack=struct.unpack_from('!HHII',t); payload=t[(t[12]>>4)*4:]; yield s+u/scale,a,bp,seq,t[13],payload,len(d)
def stream(ps):
 # sequence-space reassembly, including retransmissions, with conflicting overlap detection
 base=next((seq+1 for ts,seq,flags,p,w in ps if flags&2),None)
 if base is None:return b'',0,0,False
 data={}; conflict=False; total=0
 for ts,seq,flags,p,w in ps:
  off=(seq+bool(flags&2)-base)&0xffffffff; total+=len(p)
  for i,v in enumerate(p):
   k=off+i
   if k in data and data[k]!=v:conflict=True
   data[k]=v
 n=0
 while n in data:n+=1
 return bytes(data[i] for i in range(n)),len(data),total,conflict or n!=len(data)
def hs(data):
 pos=0; buf=b''; msgs=[]
 while pos+5<=len(data):
  typ=data[pos]; n=int.from_bytes(data[pos+3:pos+5],'big'); body=data[pos+5:pos+5+n]; pos+=5+n
  if len(body)!=n:break
  if typ==20:break # TLS1.2 CCS, TLS1.3 dummy CCS after clear handshake
  if typ==22:
   buf+=body
   while len(buf)>=4:
    k=int.from_bytes(buf[1:4],'big')
    if len(buf)<4+k:break
    msgs.append((buf[0],buf[4:4+k]));buf=buf[4+k:]
 return msgs
def hello(b):
 v=int.from_bytes(b[:2],'big'); i=35+b[34]; c=int.from_bytes(b[i:i+2],'big'); i+=3; group=None; keylen=None
 if i+2<=len(b):
  end=i+2+int.from_bytes(b[i:i+2],'big');i+=2
  while i+4<=end:
   t,n=struct.unpack_from('!HH',b,i); x=b[i+4:i+4+n];i+=4+n
   if t==43:v=int.from_bytes(x,'big')
   if t==51:group=int.from_bytes(x[:2],'big');keylen=int.from_bytes(x[2:4],'big') if len(x)>=4 else None
 return v,c,group,keylen
for name in sorted(Z.namelist()):
 if not name.endswith('/traffic.pcap'):continue
 folder=name.rsplit('/',1)[0]; rows=list(csv.DictReader(io.StringIO(Z.read(folder+'/raw.csv').decode()))); verified=list(csv.DictReader(io.StringIO(Z.read(folder+'/verified.csv').decode()))); cap=list(packets(Z.read(name))); log=Z.read(folder+'/capture.log').decode(); ports=collections.defaultdict(lambda:[[],[]]);
 for ts,a,b,seq,flags,p,w in cap:
  if a==8883: ports[b][1].append((ts,seq,flags,p,w))
  elif b==8883:ports[a][0].append((ts,seq,flags,p,w))
 logs.append(dict(batch=folder,rows=len(rows),packets=len(cap),logged=int(re.search(r'(\d+) packets captured',log)[1]),drops=int(re.search(r'(\d+) packets dropped by kernel',log)[1]),extra_ports=len(set(ports)-{int(r['client_port']) for r in rows})))
 assert len(rows)==len(verified)
 for r,old in zip(rows,verified):
  assert all(r[k]==old[k] for k in ('algorithm','latency_ms','packet_loss_percent','run_number','client_port'))
  a,b=ports[int(r['client_port'])]; ca,cu,ct,cgap=stream(a); sa,su,st,sgap=stream(b); ch=hs(ca); sh=hs(sa); hellos=[hello(x) for t,x in sh if t==2 and x[2:34].hex()!='cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c']; exp={'ECC-P256':(772,4866,23,65),'ML-KEM-768':(772,4866,513,1088),'RSA-2048':(771,157,None,None)}[r['algorithm']]; cke=[len(x) for t,x in ch if t==16]; ok=hellos==[exp] and (r['algorithm']!='RSA-2048' or cke==[258]); out.append(dict(old,independent_verified=int(ok),server_hellos=str(hellos),rsa_cke_lengths=str(cke),recorded_verified=old['negotiation_verified'],unique_tcp_payload_bytes=cu+su,captured_tcp_payload_bytes=ct+st,repeated_payload_bytes=ct+st-cu-su,captured_frame_bytes=sum(x[4] for x in a+b),client_stream_gap=cgap,server_stream_gap=sgap,packet_count=len(a)+len(b)))
d=pd.DataFrame(out); l=pd.DataFrame(logs); d.to_csv(output/'packet_audited_trials.csv',index=False);l.to_csv(output/'packet_capture_integrity.csv',index=False)
print(l.sum(numeric_only=True));print(d.groupby('algorithm')[['independent_verified','client_stream_gap','server_stream_gap']].sum());print(d[d.independent_verified==0][['algorithm','latency_ms','packet_loss_percent','run_number','server_hellos','rsa_cke_lengths']].to_string(index=False));
for c in ['was_successful','latency_ms','packet_loss_percent','bytes_transmitted','cpu_time_ms','handshake_time_ms']:d[c]=pd.to_numeric(d[c]);
s=d[d.was_successful==1]; cols=['unique_tcp_payload_bytes','captured_tcp_payload_bytes','repeated_payload_bytes','captured_frame_bytes','bytes_transmitted']; print('overall',s.groupby('algorithm')[cols].mean());print('baseline',s[(s.latency_ms==0)&(s.packet_loss_percent==0)].groupby('algorithm')[cols].agg(['mean','min','max']).to_string()); print('failures',d[d.was_successful==0][['algorithm','latency_ms','packet_loss_percent','run_number','error_msg','independent_verified']].to_string(index=False));print('zero cpu',d.groupby('algorithm').cpu_time_ms.apply(lambda x:(x==0).sum()))
s.groupby(['algorithm','latency_ms','packet_loss_percent'])[cols].agg(['count','mean','std','min','max']).to_csv(output/'packet_volume_summary.csv')
