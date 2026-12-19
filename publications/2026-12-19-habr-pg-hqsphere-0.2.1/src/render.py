from pathlib import Path as P
from typo import prose
import markdown
root=P(__file__).resolve().parents[1]
content=markdown.markdown((root/'HABR.md').read_text(),extensions=['fenced_code','tables','md_in_html'])
import re
content=re.sub(r'<img alt="([^"]*)" src="([^"]*)"\s*/?>',r'<a class="figure" href="\2"><img alt="\1" src="\2" loading="lazy"></a>',content)
html='''<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>pg_hqsphere 0.2.1 — статья для Хабра</title><style>
*{box-sizing:border-box}::selection{background:#d9e6ff;color:#182b3a}a:focus-visible{outline:2px solid #164fc1;outline-offset:4px}html{scroll-behavior:smooth}body{margin:0;background:#f9fafc;color:#172e43;font:19px/1.7 system-ui,sans-serif}main{max-width:860px;margin:0 auto;background:white;padding:40px 40px 80px}header{font:13px/1.5 ui-monospace,monospace;border-bottom:1px solid #d3dce5;padding-bottom:15px;color:#50677b}h1{font-size:clamp(29px,4.2vw,43px);line-height:1.18;letter-spacing:-.03em;margin:32px 0}h2{font-size:clamp(23px,3vw,29px);line-height:1.3;margin-top:2em}a{color:#2058ae;text-underline-offset:3px}p,li{overflow-wrap:anywhere}pre{max-width:100%;overflow:auto;padding:20px;background:#f0f4f9;border-left:1px solid #285dab;font:14px/1.7 ui-monospace,Menlo,monospace}code{font-family:ui-monospace,Menlo,monospace}.figure{display:block;margin:36px auto;max-width:480px}.figure img{width:100%;height:auto;border:0}.table-wrap{overflow:auto}table{border-collapse:collapse;font-size:16px;min-width:100%;font-variant-numeric:tabular-nums}th,td{text-align:left;border-bottom:1px solid #cbd8e4;padding:10px 12px}th{background:#eef4fb}details{margin-top:35px;font-size:16px}summary{cursor:pointer}footer{margin-top:50px;padding-top:20px;border-top:1px solid #ccd7e2;font-size:14px}footer a{margin-right:15px}.note{font-size:14px;color:#546c80}
@media(max-width:650px){body{font-size:17px}main{padding:20px 18px 50px}.figure{margin:28px auto}pre{font-size:12px;padding:14px}table{font-size:14px}th,td{padding:8px}h1{margin-top:25px}}
@media print{body{font-size:11pt;background:white}main{max-width:none;padding:0}pre{white-space:pre-wrap;font-size:8pt}.figure{margin:15px 0}h2{break-after:avoid}img,pre{break-inside:avoid}}
</style></head><body><main><header>pg_hqsphere · выпуск 0.2.1 · локальная статья для Хабра</header><p class="note">Сохранено локально. На Хабре не опубликовано. Схемы и графики можно открыть в полном размере.</p>'''
content=content.replace('<table>','<div class="table-wrap"><table>').replace('</table>','</table></div>')
html+=content+'''<footer><a href="HABR.md">Markdown</a><a href="README.md">Комплект и проверки</a><a href="data/performance.csv">CSV замеров</a><a href="sql/02_setup.sql">SQL-пример</a></footer></main></body></html>'''
for phrase in ['локальная статья для Хабра','Сохранено локально. На Хабре не опубликовано. Схемы и графики можно открыть в полном размере.','Комплект и проверки']:
 html=html.replace(phrase,prose(phrase))
(root/'index.html').write_text(html)
