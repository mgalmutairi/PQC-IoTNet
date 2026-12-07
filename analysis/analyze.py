import pandas as pd, numpy as np, scipy.stats as st, statsmodels.api as sm, statsmodels.formula.api as smf
from pathlib import Path
import sys
root=Path(__file__).resolve().parent.parent
source=Path(sys.argv[1]) if len(sys.argv)>1 else root/'data/packet_audited_trials.csv'
out=Path(sys.argv[2]) if len(sys.argv)>2 else root/'analysis/results'
out.mkdir(parents=True,exist_ok=True)
d=pd.read_csv(source); keys=['algorithm','latency_ms','packet_loss_percent','run_number']; assert len(d)==3000 and not d.duplicated(keys).any(); assert set(d.groupby(keys[:3]).size())=={50}; assert len(d.groupby(keys[:3]))==60; assert d.negotiation_verified.eq(1).all(); assert d.independent_verified.eq(1).all(); assert d.session_reused.eq(0).all(); assert d.peer_cert_sha256.nunique()==1
for a,g,v,c in [('ECC-P256',23,'TLSv1.3','0x1302'),('ML-KEM-768',513,'TLSv1.3','0x1302'),('RSA-2048',None,'TLSv1.2','0x009d')]:
 x=d[d.algorithm.eq(a)]; assert len(x)==1000 and x.wire_tls_version.eq(v).all() and x.wire_cipher_id.str.lower().eq(c).all(); assert (x.actual_group_id.isna().all() if g is None else x.actual_group_id.eq(g).all())
d=d.sort_values(keys); s=d[d.was_successful.eq(1)].copy(); s['scenario']=s.latency_ms.astype(str)+'ms_'+s.packet_loss_percent.astype(str)+'pct'; metrics=['handshake_time_ms','cpu_time_ms','memory_peak_mb','unique_tcp_payload_bytes']; rows=[]; tests=[]; sens=[]; diagnostics=[]
for k,g in s.groupby(keys[:3]):
 for m in metrics:
  x=g[m]; n=len(x); mean=x.mean(); half=st.t.ppf(.975,n-1)*x.std()/np.sqrt(n); rows.append([*k,m,n,mean,x.std(),x.median(),x.min(),x.max(),mean-half,mean+half])
pd.DataFrame(rows,columns=keys[:3]+['metric','n','mean','sd','median','min','max','ci95_low','ci95_high']).to_csv(out/'descriptive.csv',index=False)
for subset,frame in [('all_profiles',s),('TLS13_only',s[s.algorithm.ne('RSA-2048')])]:
 for m in metrics:
  for transform in ['raw','log1p']:
   z=frame.copy(); z['y']=z[m] if transform=='raw' else np.log1p(z[m]); model=smf.ols('y ~ C(algorithm, Sum)*C(scenario, Sum)',z).fit(); tab=sm.stats.anova_lm(model,typ=3); total=((z.y-z.y.mean())**2).sum(); residual=tab.loc['Residual','sum_sq'];
   for term,r in tab.drop(index=['Intercept','Residual']).iterrows(): tests.append([subset,m,transform,term,r['df'],tab.loc['Residual','df'],r.sum_sq,r.F,r['PR(>F)'],r.sum_sq/(r.sum_sq+residual),r.sum_sq/total])
   if transform=='raw':
    groups=[g.y.to_numpy() for _,g in z.groupby(['algorithm','scenario'])]; lev=st.levene(*groups,center='median'); jb=st.jarque_bera(model.resid); diagnostics.append([subset,m,lev.statistic,lev.pvalue,jb.statistic,jb.pvalue])
    robust=sm.stats.anova_lm(model,typ=3,robust='hc3');
    for term,r in robust.drop(index=['Intercept','Residual']).iterrows(): sens.append([subset,m,term,r.F,r['PR(>F)']])
a=pd.DataFrame(tests,columns=['subset','metric','scale','term','df','residual_df','ss','F','p','partial_eta2','ss_over_total']); a.to_csv(out/'anova.csv',index=False); pd.DataFrame(sens,columns=['subset','metric','term','HC3_F','HC3_p']).to_csv(out/'robust_sensitivity.csv',index=False)
r=d.groupby(keys[:3]).was_successful.agg(['size','sum']).rename(columns={'size':'attempts','sum':'successes'}); r['failures']=r.attempts-r.successes;r['success_rate']=r.successes/r.attempts
from statsmodels.stats.proportion import proportion_confint
for frame,name in [(r,'reliability.csv'),(d.groupby('algorithm').was_successful.agg(attempts='size',successes='sum'),'reliability_overall.csv')]:
 frame['failures']=frame.attempts-frame.successes; frame['success_rate']=frame.successes/frame.attempts; frame['ci95_low'],frame['ci95_high']=proportion_confint(frame.successes,frame.attempts,method='wilson'); frame.to_csv(out/name)
pd.DataFrame(diagnostics,columns=['subset','metric','levene_F','levene_p','jarque_bera','jarque_bera_p']).to_csv(out/'assumption_diagnostics.csv',index=False)
s.groupby('algorithm')[metrics].agg(['count','mean','std','median']).to_csv(out/'overall.csv'); print(a[(a.scale=='raw')].to_string(index=False)); print(pd.DataFrame(sens,columns=['subset','metric','term','HC3_F','HC3_p']).to_string(index=False)); print(s.groupby('algorithm')[metrics].mean());print(d[d.was_successful.eq(0)][keys+['error_msg']].to_string(index=False))
import matplotlib; matplotlib.use('Agg'); import matplotlib.pyplot as plt
for m in metrics:
 fig,ax=plt.subplots(figsize=(8,5)); g=s[s.packet_loss_percent.eq(0)].groupby(['algorithm','latency_ms'])[m].mean().unstack(0);g.plot(marker='o',ax=ax);ax.set(xlabel='Configured loopback delay (ms)',ylabel={'handshake_time_ms':'Connection establishment time (ms)','cpu_time_ms':'Client process CPU time (ms)','memory_peak_mb':'Peak client RSS (MiB)','unique_tcp_payload_bytes':'Unique TCP payload (bytes)'}[m],title='Zero packet loss: '+{'handshake_time_ms':'Connection establishment','cpu_time_ms':'Client process CPU','memory_peak_mb':'Peak client RSS','unique_tcp_payload_bytes':'Unique TCP payload'}[m]);fig.tight_layout();fig.savefig(out/(m+'.png'),dpi=160);plt.close(fig)
# Supplementary exploratory hypothesis checks use the same validated input.
import subprocess
subprocess.run([sys.executable,str(Path(__file__).with_name('hypothesis_checks.py')),str(source),str(out)],check=True)
