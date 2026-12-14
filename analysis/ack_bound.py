"""Synthetic model check, not a traffic trace or a detector benchmark."""
import csv
from pathlib import Path
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import FuncFormatter, MultipleLocator

out = Path("ack-results")
out.mkdir(exist_ok=True)
n, runs, seed = 1000, 1000, 314159
p = 1 - 0.013
rng = np.random.default_rng(seed)
k = np.arange(0, 251, 10)
# Every 2xx stays in the denominator. The k selected dialogs are
# independent of their latent ACK outcomes. Only other ACKs are visible.
seen = rng.binomial((n-k)[:,None], p, size=(len(k),runs))
m = np.maximum(0, p - seen/n)
x = 100*k/n
bound = p*x
avg = 100*m.mean(axis=1)
err = 1.96*100*m.std(axis=1,ddof=1)/np.sqrt(runs)
assert np.all((seen>=0)&(seen<=(n-k)[:,None]))
with (out/"summary.csv").open("w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["redirect_pct","bound_pp","mean_pp","lo95_pp","hi95_pp","mean_minus_bound_pp"])
    w.writerows(zip(x,bound,avg,avg-err,avg+err,avg-bound))
with (out/"trials.csv").open("w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["seed","replicate","n_2xx","redirected","visible_ack","reported_fraction","deficit"])
    for j,r in enumerate(k):
        w.writerows((seed,i+1,n,r,seen[j,i],p,m[j,i]) for i in range(runs))
for j in [0,1,5,10,20,25]:
    print(f"{x[j]:.0f}%: bound={bound[j]:.4f}, mean={avg[j]:.4f} +/- {err[j]:.4f} pp")
plt.rcParams.update({"font.family":"DejaVu Sans","font.size":12,"pdf.fonttype":42,"svg.fonttype":"path","axes.spines.top":False,"axes.spines.right":False})
fig,(a,b)=plt.subplots(2,1,figsize=(11,7.6),sharex=True,gridspec_kw={"height_ratios":[3.6,1.1]})
fig.subplots_adjust(left=.115,right=.973,bottom=.17,top=.9,hspace=.22)
fig.text(.115,.948,"Дефицит подтверждений ACK при скрытом перенаправлении",fontsize=17,weight="bold",color="#104862")
for ax in (a,b):
    ax.grid(color="#dce4e9",linewidth=.75)
    ax.set_axisbelow(True)
    ax.set_xlim(-.45,25.45)
    ax.xaxis.set_major_locator(MultipleLocator(5))
    ax.tick_params(length=0,pad=7)
    for sp in ax.spines.values():
        sp.set_color("#8898a4")
blue="#10628b"
a.scatter(np.repeat(x,runs),100*m.ravel(),s=8,color="#94a7b3",alpha=.12,edgecolors="none",rasterized=True)
a.plot([],[],"o",ms=5,color="#94a7b3",label="Отдельные реализации")
a.plot(x,bound,"--",lw=2,color="#20262c",label=r"Нижняя граница $(1-\delta_0)c_r$")
a.plot(x,avg,"o",ms=6,mec=blue,mfc="white",mew=1.6,label="Среднее по 1 000 реализациям")
a.set_ylabel("Дефицит ACK, п. п.",labelpad=12)
a.set_ylim(-.45,26.4)
a.legend(loc="upper left",frameon=False,fontsize=12)
b.axhline(0,color="#303b44",ls="--",lw=1.2)
b.errorbar(x,avg-bound,yerr=err,fmt="o",ms=4,color=blue,capsize=3,lw=1.4)
b.yaxis.set_major_formatter(FuncFormatter(lambda v,pos: format(v,".2f").replace(".",",")))
b.set_title("Среднее минус нижняя граница, п. п.   •   95%-е доверительные интервалы",loc="left",fontsize=12,color="#104862")
b.set_xlabel(r"Доля перенаправленных вызовов $c_r$, %",labelpad=8)
fig.text(.115,.032,"Модель Монте-Карло  •  1 000 ответов 2xx в каждой реализации  •  Фоновая доля незавершённых диалогов 1,3 %",fontsize=10,color="#455b69")
for ext in ("png","svg","pdf"):
    fig.savefig(out/("ACK_bound."+ext),dpi=300)
