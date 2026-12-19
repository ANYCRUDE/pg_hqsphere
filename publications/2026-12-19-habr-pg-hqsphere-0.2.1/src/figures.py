"""Figures for a 480px article column, with legible 284px mobile rendering."""
from pathlib import Path as P
import csv,statistics,json,math
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.font_manager import FontProperties
from matplotlib.patches import Rectangle,Circle
from typo import prose
R=P(__file__).resolve().parents[1];F=R/'assets/fonts'
REG=FontProperties(fname=str(F/'IBMPlexSerif-Regular.ttf'))
BOLD=FontProperties(fname=str(F/'IBMPlexSerif-Bold.ttf'))
MONO=FontProperties(fname=str(F/'JetBrainsMono-Regular.ttf'))
INK='#182b3a';MUTED='#40596b';BLUE='#164fc1';RED='#9b3f2c';LINE='#bac8d2';PALE='#eaf1fe'
plt.rcParams.update({'pdf.fonttype':42,'figure.facecolor':'white','axes.facecolor':'white'})
manifest=[]
def canvas(name,h):
 fig=plt.figure(figsize=(480/72,h/72),dpi=144)
 ax=fig.add_axes([0,0,1,1]);ax.set_xlim(0,480);ax.set_ylim(h,0);ax.axis('off')
 return fig,ax
def text(ax,x,y,s,size=26,color=INK,font=REG,ha='left'):
 return ax.text(x,y,prose(str(s)),fontsize=size,color=color,fontproperties=font,ha=ha,va='top',linespacing=1.25)
def line(ax,x1,y1,x2,y2,color=LINE,lw=.9):
 ax.plot([x1,x2],[y1,y2],color=color,lw=lw)
def rule(ax,y,x1=24,x2=456):line(ax,x1,y,x2,y)
def dot(ax,x,y,color,r=4,hollow=False):
 ax.add_patch(Circle((x,y),r,facecolor='white' if hollow else color,edgecolor=color,lw=1.4))
def fmt(v):return f'{v:.3f}'.replace('.',',')
def save(fig,ax,name,h):
 fig.canvas.draw();renderer=fig.canvas.get_renderer();fw,fh=fig.canvas.get_width_height()
 boxes=[]
 for t in ax.texts:
  if not t.get_text():continue
  b=t.get_window_extent(renderer)
  assert b.x0>=10 and b.x1<=fw-10 and b.y0>=10 and b.y1<=fh-10,(name,t.get_text(),b.bounds,(fw,fh))
  assert t.get_fontsize()>=24
  boxes.append({'text':t.get_text(),'font_units':t.get_fontsize(),'bounds_px':list(b.bounds)})
 for i,a in enumerate(boxes):
  x,y,w,z=a['bounds_px']
  for b in boxes[i+1:]:
   u,v,c,d=b['bounds_px']
   assert min(x+w,u+c)<=max(x,u) or min(y+z,v+d)<=max(y,v),(name,'text overlap',a['text'],b['text'])
 fig.savefig(R/'assets'/(name+'.png'),dpi=144,facecolor='white')
 fig.savefig(R/'assets'/(name+'.pdf'),facecolor='white',metadata={'CreationDate':None,'ModDate':None})
 plt.close(fig)
 manifest.append({'name':name,'width':480,'height':h,'min_font':min(b['font_units'] for b in boxes),'text_boxes':boxes})
name='01-pipeline';fig,ax=canvas(name,900)
text(ax,24,24,'Как проходит запрос',30,font=BOLD)
text(ax,24,76,'От контента до найденных ID',24,color=MUTED)
rule(ax,120)
text(ax,24,140,'Приложение',24,color=MUTED,font=BOLD)
line(ax,49,216,49,354)
line(ax,49,454,49,768)
for y,n,title in [(196,'1','Получить отпечаток'),(434,'2','Разбить ключ'),(590,'3','Найти кандидатов'),(748,'4','Проверить расстояние')]:
 dot(ax,49,y+20,BLUE,17,True)
 ax.text(49,y+20,n,fontproperties=MONO,fontsize=24,color=BLUE,ha='center',va='center')
 text(ax,84,y,title,26,font=BOLD)
text(ax,84,238,'64-битный ключ',26,font=MONO)
text(ax,84,280,'Текст, кадр, звук,',24,color=MUTED)
text(ax,84,314,'изображение',24,color=MUTED)
rule(ax,354)
text(ax,24,374,'PostgreSQL',24,color=MUTED,font=BOLD)
for i in range(4):
 x=84+i*88
 ax.add_patch(Rectangle((x,484),76,49,facecolor='white',edgecolor=LINE,lw=.8))
 ax.text(x+38,509,'16',fontsize=26,fontproperties=MONO,color=INK,ha='center',va='center')
text(ax,84,542,'Четыре блока по 16 бит',24,color=MUTED)
text(ax,84,635,'GIN по токенам блоков',24,color=MUTED)
text(ax,84,673,'Предварительный отбор',24,color=MUTED)
text(ax,84,792,'Хэмминг ≤ k',28,color=BLUE,font=MONO)
text(ax,84,838,'ID всех подходящих строк',24,color=MUTED)
save(fig,ax,name,900)
name='02-mih';fig,ax=canvas(name,776)
text(ax,24,24,'Почему нужен фильтр',30,font=BOLD)
text(ax,24,76,'Различия в битах · k = 7',24,color=MUTED)
rule(ax,120)
for j,x in enumerate([24,134,244,354]):text(ax,x+46,144,'Блок '+str(j+1),24,font=BOLD,ha='center')
text(ax,24,187,'Синий — не больше 1 различия',24,color=MUTED)
for y,nums,total,decision,color in [(246,[2,2,2,1],7,'Подходит',BLUE),(472,[0,4,4,4],12,'Отброшен',RED)]:
 for x,num in zip([24,134,244,354],nums):
  yes=num<=1
  ax.add_patch(Rectangle((x,y),92,60,facecolor=PALE if yes else 'white',edgecolor=BLUE if yes else LINE,lw=1.3 if yes else .7))
  ax.text(x+46,y+30,str(num),fontsize=30,fontproperties=MONO,color=BLUE if yes else INK,ha='center',va='center')
 text(ax,24,y+82,'Сумма различий',24,color=MUTED)
 text(ax,456,y+77,str(total),32,font=MONO,ha='right')
 text(ax,24,y+130,decision,26,font=BOLD,color=color)
 text(ax,456,y+130,f'{total} '+('≤' if total<=7 else '>')+' 7',26,font=MONO,ha='right',color=color)
rule(ax,444)
text(ax,24,684,'Каждый блок — 16 бит.',24,color=MUTED)
text(ax,24,724,'Решение — по полной сумме.',24,color=MUTED)
save(fig,ax,name,776)
name='03-latency';fig,ax=canvas(name,918)
text(ax,24,24,'Время двух запросов',30,font=BOLD)
text(ax,24,76,'Радиус 7 · пять измерений',24,color=MUTED)
rule(ax,120)
for y,dataset,n,answers in [(148,'big','2 000 016','8'),(480,'skew','100 072','70 009')]:
 text(ax,24,y,n+' строк',26,font=BOLD)
 text(ax,24,y+39,answers+' результатов',24,color=MUTED)
 rows=list(csv.DictReader((R/'data'/(dataset+'.csv')).open()))
 for offset,query,label,color in [(96,'direct','Прямой проход',MUTED),(180,'hq_radius','Маршрут с GIN',BLUE)]:
  yy=y+offset;vals=[float(r['execution']) for r in rows if r['mode']=='force_generic_plan' and r['k']=='7' and r['query']==query and int(r['trial'])>0]
  assert len(vals)==5
  med=statistics.median(vals)
  text(ax,24,yy,label,24,color=color);text(ax,456,yy,fmt(med),26,font=MONO,ha='right',color=color)
  py=yy+63;line(ax,24,py,456,py)
  for j,v in enumerate(vals):dot(ax,24+v/80*432,py+(j-2)*5,color,4)
  x=24+med/80*432;line(ax,x,py-28,x,py-16,INK,1.8)
 for v in [0,20,40,60,80]:text(ax,24+v/80*432,y+271,str(v),24,font=MONO,ha='left' if v==0 else 'right' if v==80 else 'center',color=MUTED)
rule(ax,805)
text(ax,24,826,'Время, мс · меньше — быстрее',24,color=MUTED)
text(ax,24,870,'Точка — запуск, штрих — медиана',24,color=MUTED)
save(fig,ax,name,918)
rows=list(csv.DictReader((R/'data/performance.csv').open()))
name='04-radius';fig,ax=canvas(name,820)
text(ax,24,24,'Как влияет радиус',30,font=BOLD)
text(ax,24,76,'2 000 016 ключей · медианы',24,color=MUTED)
rule(ax,120)
text(ax,24,142,'Прямой',24,color=MUTED);text(ax,24,173,'проход',24,color=MUTED)
text(ax,456,142,'Подготовленный',24,color=BLUE,ha='right');text(ax,456,173,'маршрут',24,color=BLUE,ha='right')
def logx(v):return 45+(math.log10(v)+1.3)/3.3*390
for y,k in [(230,3),(390,7),(550,12)]:
 text(ax,24,y,'k = '+str(k),26,font=BOLD)
 vals=[float(next(r['execution_median'] for r in rows if r['dataset']=='big' and r['mode']=='force_generic_plan' and int(r['k'])==k and r['query']==q)) for q in ['direct','hq_radius']]
 text(ax,24,y+46,fmt(vals[0]),28,font=MONO,color=MUTED);text(ax,456,y+46,fmt(vals[1]),28,font=MONO,color=BLUE,ha='right')
 py=y+103;line(ax,45,py,435,py);line(ax,logx(vals[0]),py,logx(vals[1]),py,INK,1.3)
 dot(ax,logx(vals[0]),py,MUTED,6,True);dot(ax,logx(vals[1]),py,BLUE,5)
 for value,label in [(.1,'0,1'),(1,'1'),(10,'10'),(100,'100')]:
  line(ax,logx(value),py-6,logx(value),py+6,LINE,.7)
  text(ax,logx(value),py+14,label,24,font=MONO,ha='center',color=MUTED)
text(ax,24,733,'Время, мс',24,color=MUTED)
text(ax,24,778,'Шкала логарифмическая',24,color=MUTED)
save(fig,ax,name,820)
name='05-cli';fig,ax=canvas(name,810)
text(ax,24,24,'Локальный поиск CLI',30,font=BOLD)
text(ax,24,76,'Медиана 30 запусков',24,color=MUTED)
rule(ax,120)
text(ax,24,145,'До оптимизации',24,color=MUTED);text(ax,456,145,'После',24,color=BLUE,ha='right')
data=list(csv.DictReader((R/'data/paired.csv').open()))
for y,lang,label in [(215,'ru','Русский · конец файла'),(375,'en','Английский'),(535,'mix','Смешанный')]:
 text(ax,24,y,label,26,font=BOLD)
 vals=[statistics.median(float(r['ms']) for r in data if r['case']==lang and r['binary_index']==idx and r['trial']!='0') for idx in ['0','1']]
 text(ax,24,y+46,fmt(vals[0]),28,font=MONO,color=MUTED);text(ax,456,y+46,fmt(vals[1]),28,font=MONO,color=BLUE,ha='right')
 py=y+103;line(ax,24,py,456,py);xs=[24+v/5*432 for v in vals];line(ax,xs[0],py,xs[1],py,INK,1.3)
 dot(ax,xs[0],py,MUTED,7,True);dot(ax,xs[1],py,BLUE,4)
for v in range(6):text(ax,24+v/5*432,676,str(v),24,font=MONO,ha='left' if v==0 else 'right' if v==5 else 'center',color=MUTED)
text(ax,24,726,'Время, мс · меньше — быстрее',24,color=MUTED)
text(ax,24,770,'Файл около 1 МиБ',24,color=MUTED)
save(fig,ax,name,810)
(R/'proof/design-metrics.json').write_text(json.dumps(manifest,ensure_ascii=False,indent=2)+'\n')
