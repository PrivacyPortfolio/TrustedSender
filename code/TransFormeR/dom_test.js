const {JSDOM}=require('jsdom'),fs=require('fs'),assert=require('assert');
const html=fs.readFileSync((process.env.SAMPLE_HTML || 'samples/general-unsubscribe.html') + '','utf8');
async function run(url,fill){
  const calls=[];
  const dom=new JSDOM(html,{url,runScripts:'dangerously',pretendToBeVisual:true,
    beforeParse(w){w.fetch=(u,o)=>{calls.push({u,o});return Promise.resolve({ok:true});};}});
  const d=dom.window.document; fill&&fill(d);
  d.getElementById('yoai-form').dispatchEvent(new dom.window.Event('submit',{cancelable:true}));
  await new Promise(r=>setTimeout(r,20));
  return {calls,d};
}
(async()=>{
 let r=await run('https://x.test/u',d=>{d.getElementById('f-combined').value=' a@b.org ';d.querySelector('input[value=org-declines]').checked=true;});
 assert.deepStrictEqual(JSON.parse(r.calls[0].o.body),{formVersion:'1.0.0',submitterEmail:'a@b.org',reasons:['org-declines']});
 assert.strictEqual(r.calls[0].u,'https://api.example.invalid/unsubscribe'); assert.strictEqual(r.calls[0].o.credentials,'omit');
 assert.strictEqual(r.d.getElementById('yoai-status').textContent,'Submitted.');
 r=await run('https://x.test/u',d=>{d.getElementById('f-combined').value='+14085550123';});
 assert.deepStrictEqual(JSON.parse(r.calls[0].o.body),{formVersion:'1.0.0',submitterPhone:'+14085550123'});
 r=await run('https://x.test/u?token='+'T'.repeat(20));
 const tf=r.d.getElementById('f-unsubscribeToken');
 assert.strictEqual(tf.readOnly,true); assert.strictEqual(tf.closest('.field').hidden,false); assert.strictEqual(r.d.querySelector('[data-combine]').hidden,true);
 assert.deepStrictEqual(JSON.parse(r.calls[0].o.body),{formVersion:'1.0.0',unsubscribeToken:'T'.repeat(20)});
 r=await run('https://x.test/u'); assert.strictEqual(r.d.getElementById('f-unsubscribeToken').closest('.field').hidden,true);
 console.log('DOM checks passed: email route, phone route, token prefill (readonly, combine hidden), token hidden when absent');
})().catch(e=>{console.error(e);process.exit(1)});
