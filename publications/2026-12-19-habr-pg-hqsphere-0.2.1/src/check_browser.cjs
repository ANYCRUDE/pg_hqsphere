const {chromium}=require('playwright'),assert=require('node:assert/strict'),{pathToFileURL}=require('url');
const path=require('path'),root=path.resolve(process.argv[2]);
(async()=>{
 const browser=await chromium.launch({channel:'chrome',headless:true,args:['--disable-background-networking','--disable-component-update']});
 try{
 for(const width of [320,390,1280]){
  const page=await browser.newPage({viewport:{width,height:950}}),errors=[];
  page.on('pageerror',e=>errors.push(e.message));
  await page.route('https://**',r=>r.abort());
  await page.goto(pathToFileURL(path.join(root,'index.html')).href);
  await page.locator('img').evaluateAll(imgs=>imgs.forEach(i=>i.loading='eager'));
  await page.waitForFunction(()=>[...document.images].every(i=>i.complete&&i.naturalWidth>0));
  assert.equal(await page.locator('h1').count(),1);
  const h1size=await page.locator('h1').evaluate(el=>parseFloat(getComputedStyle(el).fontSize));
  assert(h1size<=43);
  console.log('actual h1',width,h1size,'px');
  assert.equal(await page.locator('img').count(),5);
  assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
  assert.deepEqual(errors,[]);
  if(!process.env.CHECK_ONLY)await page.screenshot({path:path.join(root,'proof','article-'+width+'-top.png')});
  await page.locator('img').nth(2).scrollIntoViewIfNeeded();
  if(!process.env.CHECK_ONLY)await page.screenshot({path:path.join(root,'proof','article-'+width+'-chart.png')});
  const fit=await page.locator('img').evaluateAll(imgs=>imgs.every(i=>i.getBoundingClientRect().right<=innerWidth+1));
  assert(fit);
  const sizes=await page.locator('img').evaluateAll(imgs=>imgs.map(i=>({width:i.getBoundingClientRect().width,source:i.getAttribute('src')})));
  for(const s of sizes) {
    assert(s.width<=480.1);
    assert(s.width/480*24>=14);
  }
  if(!process.env.CHECK_ONLY){
    for(const n of [0,1,3,4]){
      await page.locator('img').nth(n).screenshot({path:path.join(root,'proof','figure-'+width+'-'+(n+1)+'.png')});
    }
  }
  console.log('minimum label at viewport',width,Math.min(...sizes.map(s=>s.width/480*24)).toFixed(2),'px');
  console.log('OK',width,'no page overflow, 5 figures loaded, no JS errors');
  await page.close();
 }
 }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});
