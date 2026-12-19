from pathlib import Path as P
import csv,hashlib,json,re,statistics
root=P(__file__).resolve().parents[1]
text=(root/'HABR.md').read_text()
assert '@@' not in text
assert len(text.split())>2200
assert len(re.findall(r'!\[.*?\]\(assets/',text))==5
for f in re.findall(r'!\[.*?\]\((.*?)\)',text):assert (root/f).is_file(),f
for f in (root/'sql').glob('0*.sql'):assert f.read_text().rstrip() in text,f
for name in ['01-pipeline','02-mih','03-latency','04-radius','05-cli']:
 for suffix in ['.png','.pdf']:assert (root/'assets'/(name+suffix)).stat().st_size>2000
data=list(csv.DictReader((root/'data/performance.csv').open()))
for name in ['big','skew']:
 raw=list(csv.DictReader((root/'data'/(name+'.csv')).open()))
 for query in ['direct','hq_radius']:
  values=[float(r['execution']) for r in raw if r['mode']=='force_generic_plan' and r['k']=='7' and r['query']==query and r['trial']!='0']
  assert len(values)==5
  recorded=float(next(r['execution_median'] for r in data if r['dataset']==name and r['mode']=='force_generic_plan' and r['k']=='7' and r['query']==query))
  assert recorded==statistics.median(values)
sql=(root/'proof/sql.log').read_text()
assert '16 MIH predicates match bit_count' in sql
assert '65 ordered prepared result sets match independent bit_count' in sql
assert 'server stopped' in sql
cli=(root/'proof/cli.log').read_text()
assert '"unchanged_count": 0' in cli and '"changed_count": 1' in cli
assert '"structural_match_count": 1' in cli
browser=(root/'proof/browser.log').read_text()
for w in [320,390,1280]:assert 'OK '+str(w)+' no page overflow' in browser
validation=json.loads((root/'proof/validation.json').read_text())
assert validation['published'] is False
html=(root/'index.html').read_text()
assert not re.search(r'<(?:script|link)[^>]+https?://',html)
assert '<html lang="ru">' in html
metrics=json.loads((root/'proof/design-metrics.json').read_text())
assert len(metrics)==5
assert all(m['min_font']>=24 and m['width']==480 for m in metrics)
assert '14.20 px' in browser
print('PASS article, PDF/PNG figures, measured text geometry, mobile labels >=14px, data and SQL')
