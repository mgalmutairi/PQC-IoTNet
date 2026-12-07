"""Exploratory checks for ideal conditions, packet loss, and latency sensitivity."""
import sys
from pathlib import Path
import pandas as pd
import numpy as np
from scipy import stats
import statsmodels.formula.api as smf
root=Path(__file__).resolve().parent.parent
source=Path(sys.argv[1]) if len(sys.argv)>1 else root/'data/packet_audited_trials.csv'
out=Path(sys.argv[2]) if len(sys.argv)>2 else root/'analysis/results'
out.mkdir(parents=True,exist_ok=True)
d=pd.read_csv(source); s=d[d.was_successful.eq(1)].copy(); b=s[(s.latency_ms==0)&(s.packet_loss_percent==0)]; rows=[]
for alg in ['ECC-P256','RSA-2048']:
 x=b[b.algorithm.eq('ML-KEM-768')].handshake_time_ms; y=b[b.algorithm.eq(alg)].handshake_time_ms
 result=stats.ttest_ind(x,y,equal_var=False); ci=result.confidence_interval(); rows.append(dict(comparison='ML-KEM-768 minus '+alg,n_mlkem=len(x),n_comparator=len(y),mean_difference_ms=x.mean()-y.mean(),t=result.statistic,p_two_sided=result.pvalue,ci95_low=ci.low,ci95_high=ci.high))
pd.DataFrame(rows).to_csv(out/'baseline_welch.csv',index=False)
r=d.groupby(['algorithm','packet_loss_percent']).was_successful.agg(attempts='size',successes='sum'); r['failures']=r.attempts-r.successes; r['success_rate']=r.successes/r.attempts; r.to_csv(out/'reliability_by_loss.csv')
# Exact comparison at the only loss tier with observed failures; exploratory.
loss=d[d.packet_loss_percent.eq(10)]; rows=[]
for alg in ['ECC-P256','RSA-2048']:
 a=loss[loss.algorithm.eq('ML-KEM-768')].was_successful; b=loss[loss.algorithm.eq(alg)].was_successful
 table=[[int(a.sum()),int((1-a).sum())],[int(b.sum()),int((1-b).sum())]]; test=stats.fisher_exact(table); rows.append(dict(comparison='ML-KEM-768 vs '+alg,loss_percent=10,mlkem_success=table[0][0],mlkem_failure=table[0][1],comparator_success=table[1][0],comparator_failure=table[1][1],p_two_sided=test.pvalue))
pd.DataFrame(rows).to_csv(out/'reliability_fisher_10pct.csv',index=False)
# Zero-loss slope comparison across the five configured delays, trial-level HC3;
# not an independent replicated-batch analysis.
x=s[(s.packet_loss_percent==0)&s.algorithm.ne('RSA-2048')].copy(); x['is_mlkem']=x.algorithm.eq('ML-KEM-768').astype(int); mod=smf.ols('handshake_time_ms ~ latency_ms * is_mlkem',x).fit(cov_type='HC3'); ci=mod.conf_int(); pd.DataFrame({'coefficient':mod.params,'se_HC3':mod.bse,'p':mod.pvalues,'ci95_low':ci[0],'ci95_high':ci[1]}).to_csv(out/'zero_loss_slope_HC3.csv')
