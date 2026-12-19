from pathlib import Path as P
import csv,statistics,sys
from typo import md
root=P(__file__).resolve().parents[1]
text=(root/'src/article.txt').read_text()
ticks=chr(96)*3
for f in (root/'sql').glob('0*.sql'):
 text=text.replace('@@SQL:'+f.name+'@@',ticks+'sql\n'+f.read_text().rstrip()+'\n'+ticks)
rows=list(csv.DictReader((root/'data/performance.csv').open()))
table='| k | Строк результата | Прямой проход, мс | Маршрут, мс |\n| --- | ---: | ---: | ---: |\n'
for k in [3,7,12]:
 d={r['query']:r for r in rows if r['dataset']=='big' and r['mode']=='force_generic_plan' and int(r['k'])==k}
 table+=f"| {k} | {d['direct']['rows']} | {float(d['direct']['execution_median']):.3f} | {float(d['hq_radius']['execution_median']):.3f} |\n"
text=text.replace('@@RADIUS_TABLE@@',table)
cli="""mkdir sample
printf A > sample/a.txt
hqs snapshot sample --out before.hqsnap
printf D > sample/a.txt
hqs snapshot sample --out after.hqsnap
hqs diff before.hqsnap after.hqsnap --json"""
text=text.replace('@@CLI@@',ticks+'bash\n'+cli+'\n'+ticks)
samples='<details>\n<summary>Пять измерений, использованных на графике k=7</summary>\n\n| Набор и запрос | Execution Time после прогрева, мс |\n| --- | --- |\n'
for name in ['big','skew']:
 data=list(csv.DictReader((root/'data'/(name+'.csv')).open()))
 for query in ['direct','hq_radius']:
  values=[float(r['execution']) for r in data if r['mode']=='force_generic_plan' and r['k']=='7' and r['query']==query and int(r['trial'])>0]
  assert len(values)==5
  median=statistics.median(values)
  assert median==float(next(r for r in rows if r['dataset']==name and r['k']=='7' and r['mode']=='force_generic_plan' and r['query']==query)['execution_median'])
  samples+='| '+name+' / '+query+' | '+', '.join(f'{v:.3f}' for v in values)+' |\n'
samples+='\n</details>\n'
text=text.replace('@@SAMPLES@@',samples)
assert '@@' not in text
(root/'HABR.md').write_text(md(text))
