function importText(text,subject){
  tab=/^https?:\/\/\S+$/i.test(text.trim())?'Web':subject||/^From:/im.test(text)?'Email':'SMS'
  scan={text,subject:tab==='Email'?subject:''};result=null;show('scan')
}
const $=s=>document.querySelector(s), native=!!window.CyberNative
const esc=s=>String(s??'').replace(/[&<>"']/g,m=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]))
const svg=path=>`<svg viewBox="0 0 24 24" stroke="currentColor" fill="none" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${path}</svg>`
Object.assign(icons,{
  file:svg('<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8zM14 2v6h6M8 12h8M8 16h5"/>'),
  add:svg('<path d="M5 12h14M12 5v14"/>'),
  Email:svg('<rect x="2" y="4" width="20" height="16" rx="3"/><path d="m3 6 9 7 9-7"/>'),
  Web:svg('<circle cx="12" cy="12" r="10"/><ellipse cx="12" cy="12" rx="4.5" ry="10"/><path d="M2 12h20"/>'),
  Call:svg('<path d="m6 3 3 5-2 3 6 6 3-2 5 3-1 3C12 23 1 12 3 4z"/>'),
  sun:svg('<circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5"/>'),
  moon:svg('<path d="M21 13A9 9 0 0111 3a9 9 0 1010 10z"/>'),
  SMS:icons.MessageSquareText,Other:icons.Shield
})
const art=`<svg class="art" viewBox="0 0 124 86" fill="none" aria-hidden="true">
<ellipse cx="61" cy="78" rx="46" ry="5" fill="currentColor" opacity=".08"/>
<circle cx="62" cy="41" r="39" fill="currentColor" opacity=".065"/>
<g stroke="currentColor" stroke-linejoin="round" stroke-linecap="round" stroke-width="1.6">
<path d="M17 30h29l6 6h50v37H24z" fill="var(--soft)"/>
<rect x="38" y="14" width="49" height="54" rx="5" transform="rotate(-10 38 14)" fill="var(--panel)"/>
<path d="m49 23 23-4m-21 11 28-5m-27 12 22-4" opacity=".55"/>
<path d="M25 70l6-26h76l-7 29H28z" fill="var(--soft)"/>
<path d="M56 57h16m-12 6h8M14 15h8m-4-4v8m82 2h8m-4-4v8"/>
<circle cx="8" cy="53" r="1"/><circle cx="116" cy="61" r="1"/></g></svg>`
let state={dark:true,ne:false,reports:[],community:{},web:'Off',smsOn:true}, page='home', selected='', tab='SMS', filter='All',query='',result=null,busy=false,form={},scan={},timer
const t=(en,ne)=>state.ne?ne:en
const source=s=>({SMS:t('SMS','एसएमएस'),Email:t('Email','इमेल'),Web:t('Website','वेबसाइट'),Call:t('Call','कल'),Other:t('Other','अन्य')})[s]||esc(s)
const risk=r=>({high:t('High risk','उच्च जोखिम'),review:t('Needs review','जाँच गर्नुहोस्'),low:t('No strong signals','बलियो सङ्केत भेटिएन'),unknown:t('Inconclusive','निष्कर्ष आएन'),info:t('Unclassified','वर्गीकरण छैन')})[r]||t('Saved','सुरक्षित')
const day=n=>new Date(n).toLocaleString(state.ne?'ne-NP':'en-GB',{month:'short',day:'numeric',year:'numeric',hour:'2-digit',minute:'2-digit'})
const tr={
'DMARC failed for this email':'इमेलको DMARC असफल भयो',
'SPF and DKIM both failed':'SPF र DKIM दुवै असफल भए',
'Suspicious link in the HTML email':'इमेलमा शंकास्पद लिङ्क छ',
'Asks you to send or reveal a verification code':'प्रमाणीकरण कोड पठाउन वा बताउन भनिएको छ',
'Verification code combined with a link and pressure to act':'प्रमाणीकरण कोडसँगै लिङ्क र हतार गर्ने दबाब छ',
'A verification code was mentioned. Keep it private even if the sender looks familiar.':'प्रमाणीकरण कोड उल्लेख छ। परिचित प्रेषकलाई पनि कोड नदिनुहोस्।',
'Android did not provide readable message text':'एन्ड्रोइडबाट पढ्न मिल्ने सन्देश आएन', 
'URL matches OpenPhish community feed':'लिङ्क ओपनफिस सूचीमा छ',
'Different URL on this host appears in OpenPhish':'यो होस्टको अर्को लिङ्क ओपनफिस सूचीमा छ',
'Link contains an external destination':'लिङ्कमा बाहिरी गन्तव्य छ',
'Sensitive value in the query string':'लिङ्कमा संवेदनशील विवरण छ',
'Direct application download':'एप सीधै डाउनलोड हुन्छ',
'Lookalike characters in a financial brand':'वित्तीय संस्थाको नामसँग मिल्ने अक्षर',
'Mixed writing systems in one domain label':'डोमेनमा मिश्रित लिपि छ',
'Account action at a numeric address':'अङ्कको ठेगानामा खाता सम्बन्धी कार्य',
'Deep subdomains with an account request':'धेरै तहको डोमेनमा खाताको अनुरोध',
'Brand outside its reference domain with account action':'संस्थाको मूल डोमेन बाहिर खाताको अनुरोध',
'Project settings saved.':'परियोजनाको सेटिङ सुरक्षित भयो।',
'Check the Supabase URL and publishable key.':'सुपाबेस ठेगाना र सार्वजनिक कुञ्जी जाँच्नुहोस्।',
'Could not connect. Check the account, network and Supabase configuration.':'जडान भएन। खाता, नेटवर्क र सुपाबेस जाँच्नुहोस्।',
'Signed in.':'लग इन भयो।',
'Signed out. Family sharing is off.':'लग आउट भयो। पारिवारिक साझेदारी बन्द छ।',
'Sharing enabled.':'साझेदारी चालू भयो।',
'Sharing disabled.':'साझेदारी बन्द भयो।',
'Account created. Check your email, then sign in.':'खाता बन्यो। इमेल जाँचेर लग इन गर्नुहोस्।',
'Account created and signed in.':'खाता बन्यो र लग इन भयो।',
'Internationalized domain needs review':'अन्तर्राष्ट्रिय डोमेन जाँच्नुहोस्',
'Invalid or unusual port':'असामान्य पोर्ट',
'Link uses an unrecognized destination with an account or prize request':'अपरिचित लिङ्कसहित खाता वा पुरस्कारको अनुरोध',
'Sensitive action over an unencrypted connection.':'असुरक्षित जडानमा संवेदनशील काम।',
'Matches a previous report on this device':'फोनको अघिल्लो रिपोर्टसँग मिल्छ',
'Prize linked to a payment request':'पुरस्कारका लागि भुक्तानीको माग',
'Similar urgent or prize links arriving from different senders':'फरक प्रेषकबाट मिल्दोजुल्दो लिङ्क आएका छन्',
'Possible family impersonation. Call a number you already know.':'परिवार बनेर छल गर्न खोजेको हुन सक्छ। चिनेको नम्बरमा कल गर्नुहोस्।',
'Request for confidential banking details or a private code':'गोप्य बैंक विवरण वा कोड मागिएको छ',
'Requests a one-time code, password or PIN':'ओटीपी, पासवर्ड वा पिन मागिएको छ',
'Sender is outside the confirmed directory':'प्रेषकको पहिचान पुष्टि भएको छैन',
'No obvious risk. Origin unverified.':'स्पष्ट जोखिम भेटिएन। स्रोत अपुष्ट छ।',
'Matches a previously reported pattern':'पहिलेको उजुरीसँग मिल्दोजुल्दो छ',
'From and Reply-To use different domains':'प्रेषक र जवाफ पठाउने डोमेन फरक छन्',
'Supplied header reports an email authentication failure':'हेडरमा इमेल प्रमाणीकरण असफल भएको देखिन्छ',
'Potentially executable attachment or download':'चलाउन मिल्ने जोखिमयुक्त फाइल हुन सक्छ',
'Bulk promotional language':'प्रचारात्मक भाषा छ',
'Sender domain has phishing indicators':'प्रेषकको डोमेन शंकास्पद छ',
'Sender address unavailable or incomplete':'प्रेषकको ठेगाना अपूर्ण वा उपलब्ध छैन',
'Sender identity unverified':'प्रेषकको पहिचान अपुष्ट छ',
'Authentication headers unavailable':'प्रमाणीकरण हेडर उपलब्ध छैन',
'Pasted headers cannot prove authenticity':'टाँसिएका हेडरले प्रामाणिकता पुष्टि गर्दैनन्',
'Reported by you. Verify independently.':'तपाईंले रिपोर्ट गर्नुभएको हो। छुट्टै जाँच गर्नुहोस्।',
'Possible institution lookalike':'संस्थासँग मिल्दोजुल्दो नक्कली डोमेन हुन सक्छ',
'Suspicious domain structure or account request.':'शंकास्पद डोमेन बनावट वा खाताको अनुरोध।',
'The address contains a misleading sign-in prefix.':'ठेगानाको सुरुवात भ्रामक छ।',
'User information obscures the destination':'ठेगानाले वास्तविक गन्तव्य लुकाएको छ',
'Unencrypted HTTP':'असुरक्षित HTTP जडान',
'Numeric address':'अङ्कमा लेखिएको ठेगाना',
'Shortened URL':'छोटो बनाइएको लिङ्क',
'Security DNS returned a blocking address':'सुरक्षा डीएनएसले अवरोध जनायो',
'Message is hidden or incomplete':'सन्देश लुकेको वा अपूर्ण छ',
'Possible promotional spam requesting action':'कदम चाल्न आग्रह गर्ने विज्ञापन हुन सक्छ',
'Request for a private code or password':'गोप्य कोड वा पासवर्ड मागिएको छ',
'Caller ID only. Call audio was not inspected.':'कल गर्नेको नम्बर मात्र हेरिएको हो। कुराकानी सुनिएको छैन।',
'Threatens account loss or pressures you to act quickly':'खाता बन्द हुने धम्की वा हतारको दबाब छ',
'Requests a money transfer':'पैसा पठाउन भनिएको छ',
'Promises a prize or refund, or asks for an advance fee':'पुरस्कारको प्रलोभन वा अग्रिम शुल्कको माग छ',
'Link does not match the named institution':'लिङ्क र संस्थाको नाम मिलेन',
'Suspicious link structure or lookalike domain':'शंकास्पद लिङ्क वा नक्कली जस्तो डोमेन',
'Shortened link conceals the destination':'छोटो लिङ्कले गन्तव्य लुकाउँछ',
'Family impersonation pattern with a money request':'परिवारको सदस्य बनेर पैसा मागेको हुन सक्छ'
}
const localize=s=>esc(String(s||'').split('\n').map(l=>state.ne&&tr[l]||l).join('\n'))
const btn=(a,text,icon='',cls='',extra='')=>`<button class="${cls}" data-do="${esc(a)}" ${extra}>${icons[icon]||''}${text}</button>`
const row=(a,title,sub,icon,tail=icons.ChevronRight)=>btn(a,`<span class="bubble">${icons[icon]}</span><span class="grow"><b>${title}</b><small>${sub}</small></span>${tail}`,'','line')
const sw=on=>`<span class="switch ${on?'on':''}" aria-hidden="true"></span>`
const toggle=(a,title,sub,icon,on)=>row(a,title,sub+' · '+(on?t('On','खुला'):t('Off','बन्द')),icon,sw(on))
const field=(key,title,placeholder='',limit=120,area=false,type='text',data=form)=>`<label>${title}${area?`<textarea name="${key}" placeholder="${esc(placeholder)}" maxlength="${limit}">${esc(data[key])}</textarea>`:`<input name="${key}" type="${type}" maxlength="${limit}" value="${esc(data[key])}" placeholder="${esc(placeholder)}">`}</label>`
const addBtn=()=>btn('incident',t('Report incident','घटना रिपोर्ट'), 'add','primary')
const heading=(title,more='')=>`<div class="section row"><div class="title">${btn('back','','ArrowLeft','round',`aria-label="${t('Back','पछाडि')}"`)}<h1>${title}</h1></div>${more}</div>`
function toast(msg){$('#toast').textContent=msg;clearTimeout(timer);timer=setTimeout(()=>$('#toast').textContent='',4400)}
function send(action,params={}){if(native) CyberNative.send(JSON.stringify({action,...params}));else preview(action,params)}
function receive(data){
  const input=document.activeElement
  const key=input?.name, start=input?.selectionStart, end=input?.selectionEnd
  if(JSON.stringify(data)===JSON.stringify(state))return
  state=data;render()
  if(key){
    const target=document.getElementsByName(key)[0]
    target?.focus({preventScroll:true})
    if(target&&start!=null)target.setSelectionRange(start,end)
  }
}
function response(message,area){
  if(area==='incident')toast(t('Unable to save. Check the website and fields.','सुरक्षित गर्न सकिएन। विवरण जाँच्नुहोस्।'))
  else if(area==='family'){if($('#notice'))$('#notice').textContent=localize(message);toast(localize(message))}
}
function show(target){
  page=target;render();window.scrollTo(0,0)
  $('main').classList.remove('arrive');void $('main').offsetWidth;$('main').classList.add('arrive')
}
function goBack(){if(page==='community')form={};if(page==='detail')show('reports');else if(page==='community'||page==='gmail')show('settings');else if(page!=='home')show('home');else if(native)send('exit')}
function render(){
  document.documentElement.lang=state.ne?'ne':'en'
  document.documentElement.className=state.dark?'':'light'
  const nav=[['home',t('Home','गृह'),'House'],['scan',t('Scan','जाँच'),'ScanLine'],['reports',t('Reports','रिपोर्ट'),'file'],['settings',t('Protection','सुरक्षा'),'Shield']]
  const active=({detail:'reports',incident:'reports',community:'settings',gmail:'settings'})[page]||page
  $('header').innerHTML=`<div class="wrap">${btn('home','<span>Cyber<span>Sathi</span></span>','ShieldCheck','brand')}
  <nav>${nav.map(([a,l,i])=>btn(a,l,i,a===active?'active':'',a===active?'aria-current="page"':'')).join('')}</nav>
  <div class="cluster">${btn('ne',t('नेपाली','English'),'','lang')}${btn('dark','',state.dark?'sun':'moon','round',`aria-label="${t('Switch theme','थिम बदल्नुहोस्')}"`)}</div></div>`
  const views={home,gmail,quiz,scan:()=>heading(t('Scanner','जाँच'))+scanner(),reports,incident,detail,settings,community}
  $('main').innerHTML=`<div class="${page==='home'?'':'narrow'}">${views[page]()}</div>`
  if($('#senderValue'))send('sender',{id:selected})
}
function home(){
  const ready=state.listening&&(state.smsOn||state.mail)
  return `<section class="hero"><div>
    <div class="eyebrow"><span class="dot"></span>${native?t('On-device scanner','यन्त्रमा जाँच'):t('Browser preview','ब्राउजर पूर्वावलोकन')}</div>
    <h1>${t('Spot scams early.','ठगी बेलैमा चिन्नुहोस्।')}</h1>
    <p>${t('Check suspicious messages and links. Keep every incident in one place.','शंकास्पद सन्देश र लिङ्क जाँच्नुहोस्। सबै घटना एकै ठाउँमा राख्नुहोस्।')}</p>
    ${addBtn()}
  </div></section>
  ${native&&state.smsOn&&(!state.sms||!state.listening||!state.alerts||!state.smsSource?.chosen&&!state.smsSource?.default)?'<div class="notice" style="margin-top:14px">'+btn('settings',t('Check SMS protection','एसएमएस सुरक्षा जाँच्नुहोस्')+icons.ChevronRight,'Bell','link')+'</div>':''}
  <div class="grid">${scanner()}
  <section class="card stack"><div class="row"><div class="title">${icons.file}<h2>${t('Recent reports','हालका रिपोर्ट')}</h2></div>
  ${btn('reports',t('View all','सबै हेर्नुहोस्')+icons.MoveRight,'','link')}</div>
  ${state.reports.length?`<div>${state.reports.slice(0,3).map(reportRow).join('')}</div>`:empty()}
  </section></div>
  <section class="card strip">
  ${row('settings',t('Background checks','स्वचालित जाँच'),!native?t('Android setup','एन्ड्रोइड सेटअप'):ready?t('Listening for previews','सूचना जाँच चालू'):t('Set up alerts','सूचना मिलाउनुहोस्'),'Bell')}
  ${row('settings',t('Web protection','वेब सुरक्षा'),state.web==='On'?t('DNS guard on','डीएनएस चालू'):t('Manage DNS guard','डीएनएस सेटिङ'),'Web')}
  ${row('community',t('Community feed','सामुदायिक रिपोर्ट'),state.community.enabled?t('Manage sharing','साझेदारी मिलाउनुहोस्'):t('Local reports only','स्थानीय रिपोर्ट मात्र'),'UsersRound')}
  </section>
  <section class="card" style="margin-top:16px;padding:6px 20px">${row('practice',t('Spot the scam','ठगी चिन्नुहोस्'),t('Practice with 8 fictional situations','८ काल्पनिक अवस्थाको अभ्यास गर्नुहोस्'),'Play')}</section>`
}
function empty(){
  return `<div class="empty">${art}<h3>${t('No reports yet','अहिलेसम्म रिपोर्ट छैन')}</h3><p>${t('Flagged scans appear here automatically. Repeat detections stay together.','शंकास्पद नतिजा स्वतः यहाँ आउँछन्। दोहोरिएका घटना सँगै रहन्छन्।')}</p>
  ${btn('incident',t('Create a report','रिपोर्ट बनाउनुहोस्'),'add','link')}</div>`
}
function scanner(){
  const web=tab==='Web',email=tab==='Email'
  return `<section class="card stack" id="scanner">
  <div class="row"><div class="title">${icons.ScanLine}<h2>${t('Quick scan','द्रुत जाँच')}</h2></div>
  ${btn('sample',t('Try example','नमुना हेर्नुहोस्'),'Play','link')}</div>
  <div class="tabs">${['SMS','Email','Web'].map(k=>btn('tab-'+k,source(k),k,tab===k?'active':'')).join('')}</div>
  ${tab==='SMS'?field('number',t('Sender number or ID (optional)','प्रेषक नम्बर वा आईडी (ऐच्छिक)'),'+977…',120,false,'text',scan):''}
  ${tab==='SMS'&&native&&page==='scan'?btn('settings',state.smsEvidence?t('Flagged messages saved with codes masked','कोड लुकाएर शंकास्पद सन्देश राखिन्छ'):t('Message saving off · settings','सन्देश भण्डारण बन्द · सेटिङ'),'LockKeyhole','link'):''}
  ${email?gmailLink():''}
  ${email?field('number',t('From (optional)','प्रेषक (ऐच्छिक)'),'name@example.org',120,false,'text',scan)+field('subject',t('Subject (optional)','विषय (ऐच्छिक)'),' ',240,false,'text',scan):''}
  <textarea maxlength="6000" ${busy?"readonly":""} aria-label="${source(tab)}" name="text" placeholder="${web?t('Paste a website address…','वेबसाइटको ठेगाना राख्नुहोस्…'):email?t('Paste the email, including headers if available…','हेडरसहित इमेल राख्नुहोस्…'):t('Paste or type a suspicious message…','शंकास्पद सन्देश राख्नुहोस्…')}">${esc(scan.text)}</textarea>
  ${web&&native?`<label class="check"><input name="online" type="checkbox" ${scan.online?'checked':''}>${t('Online checks · Cloudflare Security receives the hostname. OpenPhish list downloads for local comparison.','क्लाउडफ्लेयरमा होस्ट नाम मात्र पठाइन्छ। ओपनफिस सूची डाउनलोड गरी फोनमै जाँचिन्छ।')}</label>`:''}
  ${btn('check',busy?t('Checking…','जाँच हुँदैछ…'):t('Scan now','जाँच गर्नुहोस्'),'ScanLine','primary full',busy?'disabled':'')}
  ${result?verdict(result):''}
  ${!native&&page==='scan'?`<small>${t('Preview uses simplified local rules and temporary reports. The Android app adds background checks, live DNS and encrypted evidence.','पूर्वावलोकनमा सरल नियम र अस्थायी रिपोर्ट छन्। पूर्ण सुविधा एन्ड्रोइडमा उपलब्ध छ।')}</small>`:''}
  </section>`
}
function webSummary(r){
 if(!r.feed)return ''
 const info={off:t('Online checks off','अनलाइन जाँच बन्द'),exact:t('Listed URL','लिङ्क सूचीमा छ'),host:t('Host match only','होस्ट मात्र मिल्यो'),absent:t('No match in this snapshot','यो सूचीमा भेटिएन'),unavailable:t('Feed unavailable','सूची उपलब्ध छैन')}
 return '<div class="notice"><b>'+t('Domain boundary','मुख्य डोमेन')+'</b> · '+esc(r.root)+'<br>OpenPhish · '+info[r.feed]+(r.entries?' · '+r.entries+' URLs':'')+'<br>'+t('A clean result cannot rule out fraud.','जोखिम नदेखिए पनि ठगी हुन सक्छ।')+'</div>'
}
function verdict(r){
  const status={resolved:t('DNS returned an IPv4 address.','डीएनएसमा IPv4 ठेगाना भेटियो।'),missing:t('Domain not found.','डोमेन फेला परेन।'),unavailable:t('Live check unavailable.','प्रत्यक्ष जाँच उपलब्ध छैन।'),filtered:t('Possible DNS block.','डीएनएसले रोकेको हुन सक्छ।'),empty:t('No IPv4 record returned.','IPv4 रेकर्ड भेटिएन।'),skipped:t('Local or reserved name. DNS skipped.','स्थानीय ठेगाना जाँचिएन।'),off:t('Local address checks only.','ठेगानाको स्थानीय जाँच मात्र।')}
  return `<div class="result stack" role="status"><h3 class="${esc(r.risk)}">${risk(r.risk)}</h3>
  ${r.domain?`<b>${esc(r.domain)}</b><p>${status[r.dns]} ${t('Page contents were not inspected.','पृष्ठको सामग्री जाँचिएको छैन।')}</p>`:''}
  ${webSummary(r)}
  ${r.details?`<p class="details">${localize(r.details)}</p>`:''}
  ${r.votes?`<b>${r.votes} ${t('community reporters','सामुदायिक रिपोर्टकर्ता')}</b>`:''}
  <p>${t('Verify through a trusted channel before sharing money or codes. A scan cannot prove authenticity.','पैसा वा कोड दिनुअघि भरपर्दो माध्यमबाट पुष्टि गर्नुहोस्। जाँचले प्रामाणिकता प्रमाणित गर्दैन।')}</p>
  ${r.id?btn('open-'+r.id,t('View saved report','रिपोर्ट हेर्नुहोस्')+icons.MoveRight,'','link'):btn('convert',t('Report this incident','घटना रिपोर्ट गर्नुहोस्'),'add','link')}</div>`
}
function reportRow(r){
  const count=r.count||1
  return row('open-'+r.id,`${source(r.source)} · ${r.domain?esc(r.domain):r.confirmed?t('Reported','रिपोर्ट गरिएको'):risk(r.risk)}`,
    `${day(r.time)}${count>1?' · ×'+count:''}`,r.source,
    `<span class="badge ${r.closed?'muted':esc(r.risk)}">${r.closed?t('Closed','बन्द'):r.risk==='high'?t('High','उच्च'):t('Open','खुला')}</span>${icons.ChevronRight}`)
}
function list(){
  const rows=state.reports.filter(r=>{
    const matches=filter==='All'||filter==='Open'&&!r.closed||filter==='Closed'&&r.closed||filter==='Repeat'&&r.count>1||filter==='High'&&r.risk==='high'
    return matches&&[source(r.source),r.source,r.domain,r.title,r.details,localize(r.details),r.id].join(' ').toLowerCase().includes(query.toLowerCase())
  })
  return rows.length?rows.map(reportRow).join(''):`<div class="empty"><p>${t('No matching reports','मिल्दो रिपोर्ट छैन')}</p>${btn('reset',t('Clear filters','फिल्टर हटाउनुहोस्'),'','link')}</div>`
}
function reports(){
  const all=state.reports
  return heading(t('Reports','रिपोर्ट'),addBtn())+`<div class="card stack">
  ${all.length?`<div class="row"><b>${all.length} ${t('incidents','घटना')}</b><small>${all.reduce((sum,r)=>sum+(r.count||1),0)} ${t('occurrences','पटक')}</small></div>
  <input type="search" name="search" placeholder="${t('Search source, reason, domain or ID','स्रोत, कारण, डोमेन वा आईडी खोज्नुहोस्')}" value="${esc(query)}">
  <div class="flex">${Object.entries({All:'सबै',Open:'खुला',High:'उच्च',Repeat:'दोहोरिएका',Closed:'बन्द'}).map(([en,ne])=>btn('filter-'+en,t(en,ne),'','chip '+(filter===en?'selected':''))).join('')}</div>
  <div id="list">${list()}</div>`:empty()}
  <small class="rule">${native?t('The latest 200 incidents stay on this phone. No police complaint is sent automatically.','पछिल्ला २०० घटना फोनमा रहन्छन्। प्रहरीलाई स्वतः उजुरी पठाइँदैन।'):t('Temporary browser session. Use the Android app to keep evidence.','अस्थायी ब्राउजर सत्र। प्रमाण राख्न एन्ड्रोइड एप प्रयोग गर्नुहोस्।')}</small>
  </div>`
}
function incident(){
  const kind=form.source||'SMS'
  return heading(t('New report','नयाँ रिपोर्ट'))+`<section class="card stack" id="incident">
  <label>${t('Where did it happen?','घटना कहाँ भयो?')}
  <select name="source">${['SMS','Email','Web','Call','Other'].map(k=>`<option value="${k}" ${kind===k?'selected':''}>${source(k)}</option>`).join('')}</select></label>
  ${kind==='Web'?'':field('number',kind==='Email'?t('Sender email','प्रेषकको इमेल'):t('Phone or sender ID','फोन वा प्रेषक आईडी'))}
  ${field('website',kind==='Web'?t('Website address (required)','वेबसाइट ठेगाना (अनिवार्य)'):t('Related website (optional)','सम्बन्धित वेबसाइट (ऐच्छिक)'),'https://',1000)}
  ${kind==='Call'||kind==='Web'?'':field('message',t('Original message','मूल सन्देश'),t('Remove sensitive values first','गोप्य विवरण पहिले हटाउनुहोस्'),6000,true)}
  ${field('description',t('What happened?','के भयो?'),t('Describe the request, time and any loss','के मागियो, समय र क्षति उल्लेख गर्नुहोस्'),6000,true)}
  <p class="notice">${native?t('Evidence is encrypted on this phone. We mask likely secrets and keep only the website hostname. Check for private details before saving.','प्रमाण फोनमै इन्क्रिप्ट हुन्छ। सम्भावित गोप्य विवरण लुकाइन्छ र वेबसाइटको होस्ट नाम मात्र राखिन्छ। सुरक्षित गर्नुअघि जाँच्नुहोस्।'):t('Preview keeps a temporary summary only. Use sample data.','पूर्वावलोकनमा अस्थायी सारांश मात्र रहन्छ। नमुना विवरण प्रयोग गर्नुहोस्।')}</p>
  ${state.community.enabled?`<small>${t('Community sharing is on. Eligible reports send a pattern fingerprint.','सामुदायिक साझेदारी चालू छ। मिल्दो ढाँचाको ह्यास पठाइन्छ।')}</small>`:''}
  ${btn('save',t('Save report','रिपोर्ट सुरक्षित गर्नुहोस्'),'file','primary')}
  <small>${t('Saving does not submit a police complaint.','यसले प्रहरीमा उजुरी पठाउँदैन।')}</small></section>`
}
function detail(){
  const r=state.reports.find(x=>x.id===selected)
  if(!r)return reports()
  return heading(t('Incident details','घटनाको विवरण'))+`<div class="stack">
  <div class="card stack"><div class="row"><div class="title">${icons[r.source]}<h2>${source(r.source)}</h2></div><span class="badge ${esc(r.risk)}">${risk(r.risk)}</span></div>
  ${r.domain?`<b class="details">${esc(r.domain)}</b>`:''}
  <small>#${esc(r.id.slice(0,8))} · ${r.closed?t('Closed','बन्द'):t('Open','खुला')} · ${r.count||1} ${t('occurrences','पटक')}</small>
  <p class="details">${localize(r.details)}</p>
  <div class="rule"><p>${t('First seen','पहिलो पटक')} · ${day(r.first||r.time)}</p><p>${t('Latest','पछिल्लो पटक')} · ${day(r.time)}</p></div>
  ${r.source==='SMS'?senderPanel():''}
  ${native?`<div id="evidence">${btn('evidence',t('Review private evidence','निजी प्रमाण हेर्नुहोस्'),'LockKeyhole','link')}</div>`:''}
  ${r.storageError?`<p class="high">${t('Evidence encryption failed. Only a summary was saved.','प्रमाण इन्क्रिप्ट भएन। सारांश मात्र राखियो।')}</p>`:''}
  ${r.votes?`<b class="accent">${r.votes} ${t('accounts reported this pattern','खाताले यो ढाँचा रिपोर्ट गरे')}</b>`:''}
  ${r.confirmed?`<small>${t('Marked suspicious by you','तपाईंले शंकास्पद चिन्ह लगाउनुभयो')}</small>`:''}
  ${state.community.enabled&&r.eligible?`<small>${t('Confirming queues a community vote. Withdrawing queues its removal.','पुष्टि गर्दा सामुदायिक मत जान्छ। फिर्ता गर्दा हट्छ।')}</small>`:''}
  <div class="flex">${r.confirmed&&(!state.community.enabled||!r.eligible||r.voted)?btn('withdraw',t('Withdraw confirmation','पुष्टि फिर्ता'),'','secondary'):btn('confirm',state.community.enabled&&r.eligible?t('Confirm & contribute','पुष्टि र साझा'):t('Mark suspicious','शंकास्पद छ'),'Check','secondary')}
  ${btn('close',r.closed?t('Reopen','फेरि खोल्नुहोस्'):t('Close case','घटना बन्द गर्नुहोस्'),'','secondary')}</div>
  </div>
  <div class="card stack"><h2>${t('Cyber Bureau complaint','साइबर ब्युरो उजुरी')}</h2>
  <p>${t('Keep original screenshots and links. Review the official form and required identification. Edit the draft in your email app before deciding to send.','मूल स्क्रिनसट र लिङ्क राख्नुहोस्। आधिकारिक फारम र परिचयपत्रको आवश्यकता जाँच्नुहोस्। इमेल पठाउनुअघि मस्यौदा हेर्नुहोस्।')}</p>
  ${btn('prepareComplaint',t('Review email draft','इमेल मस्यौदा हेर्नुहोस्'),'Email','primary')}
  ${btn('openBureau',t('Official forms and instructions','आधिकारिक फारम र निर्देशन')+icons.ArrowUpRight,'','link')}
  </div><div class="row">${btn('shareReport',t('Share summary','सारांश साझा गर्नुहोस्'),'ArrowUpRight','secondary')}${btn('delete',t('Delete','हटाउनुहोस्'),'','destructive')}</div></div>`
}
function settings(){
  const access=state.sms&&state.listening
  const running=['On','Waiting for network'].includes(state.web)
  const off=t('Not enabled','सक्रिय छैन'),on=t('Enabled','चालू छ')
  return heading(t('Protection','सुरक्षा'))+`<div class="stack">
  ${native?'':`<p class="notice">${t('Preview only. Android handles system permissions, storage and notifications.','पूर्वावलोकन मात्र। अनुमति, भण्डारण र सूचना एन्ड्रोइडमा चल्छन्।')}</p>`}
  ${native?'<section class="card">'+gmailLink()+'</section>':''}
  <section class="card"><h2>${t('Background checks','स्वचालित जाँच')}</h2>
  ${row('sms',t('Notification access','सूचनाको पहुँच'),access?t('Connected','जोडिएको'):state.sms?t('Waiting for connection','जडानको प्रतीक्षा'):t('Allow Android notification access','एन्ड्रोइड सूचना पहुँच दिनुहोस्'),'Smartphone')}
  ${toggle('smsOn',t('SMS previews','एसएमएस सूचना'),t('Default messaging app','मुख्य सन्देश एप'),'SMS',state.smsOn)}
  ${native?smsStatus():''}
  ${toggle('smsEvidence',t('Save flagged SMS text','शंकास्पद एसएमएस राख्नुहोस्'),t('Encrypted on this phone with likely codes masked. Sender IDs are kept even when off.','कोड लुकाएर फोनमै इन्क्रिप्ट हुन्छ। बन्द गरे पनि प्रेषक सुरक्षित रहन्छ।'),'LockKeyhole',state.smsEvidence)}
  ${toggle('mail',t('Email previews','इमेल सूचना'),state.gmail?.on?t('Other mail apps only. Gmail uses direct checks.','अन्य मेल एप मात्र। जिमेल सिधै जाँचिन्छ।'):t('Gmail, Outlook, Samsung, Yahoo, Proton, K-9 and Thunderbird','जिमेल, आउटलुक, सामसङ, याहु, प्रोटोन, K-9 र थन्डरबर्ड'),'Email',state.mail)}
  <p class="notice">${t('Android grants broad notification access. CyberSathi reads selected app previews only. Hidden text, inbox history, attachments and call audio are outside these checks.','एन्ड्रोइडले सबै सूचनामा पहुँच दिन्छ। यहाँ छानिएका एपको देखिने सूचना मात्र जाँचिन्छ। लुकेका सन्देश, पुराना इमेल, फाइल र फोन वार्ता जाँचिँदैन।')}</p>
  ${row('alerts',t('Warning notifications','चेतावनी सूचना'),state.alerts&&state.webAlerts?on:off,'Bell')}
  ${row('calls',t('Caller ID history','कल इतिहास'),state.calls?on:t('Optional · Android 10+','ऐच्छिक · एन्ड्रोइड १०+'),'Call')}
  ${toggle('setEvidenceCapture',t('Email and call evidence','इमेल र कल प्रमाण'),t('Encrypt flagged email excerpts and caller details','शंकास्पद इमेल र कल विवरण सुरक्षित गर्नुहोस्'),'LockKeyhole',state.evidenceCapture)}
  </section>
  <section class="card"><h2>${t('Web protection','वेब सुरक्षा')}</h2>
  ${row(running?'stopWeb':'startWeb',running?t('Stop DNS guard','डीएनएस रोक्नुहोस्'):t('Start DNS guard','डीएनएस सुरु गर्नुहोस्'),state.web==='On'?on:state.web==='Waiting for network'?t('Waiting for network','नेटवर्क कुर्दै'):t('Android 10+ · uses the VPN slot','एन्ड्रोइड १०+ · भीपीएन चाहिन्छ'),'Web')}
  <p>${t('Checks supported DNS requests locally. Encrypted DNS, cached addresses and page content may be missed. Another VPN may disconnect.','स्थानीय डीएनएस अनुरोध जाँचिन्छ। इन्क्रिप्ट गरिएको डीएनएस, क्यास र पृष्ठको सामग्री छुट्न सक्छ। अर्को भीपीएन छुट्न सक्छ।')}</p>
  ${toggle('setBlocking',t('Block high-risk domains','उच्च जोखिमका डोमेन रोक्नुहोस्'),t('May block legitimate sites. Community votes alone never block.','वास्तविक साइट पनि रोकिन सक्छ। मत मात्रैका आधारमा रोकिँदैन।'),'Shield',state.blocking)}
  ${row('overlaySettings',t('Full-screen warnings','पूरा स्क्रिन चेतावनी'),state.overlayAllowed?on:off,'Eye')}
  ${btn('testWarning',t('Test offline warning','चेतावनी परीक्षण'),'Play','link')}</section>
  <section class="card">
  ${row('community',t('Community & family','समुदाय र परिवार'),t('Account, matching and alert sharing','खाता, मिलान र सूचना साझेदारी'),'UsersRound')}
  ${toggle('dark',t('Dark mode','गाढा थिम'),t('Theme','थिम'),'moon',state.dark)}
  ${row('ne',t('Language','भाषा'),t('English · नेपाली','नेपाली · English'),'Web')}
  ${state.reports.length?btn('clearReports',t('Delete all local reports','सबै स्थानीय रिपोर्ट हटाउनुहोस्'),'','destructive full'):''}
  </section></div>`
}
function community(){
  const c=state.community
  return heading(t('Community','समुदाय'))+`<div class="stack">
  <section class="card stack"><div class="title">${icons.UsersRound}<h2>${t('Shared warnings','साझा चेतावनी')}</h2></div>
  <p>${t('Two distinct accounts reporting the same pattern can trigger a local warning on another phone. The feed counts one vote per account over 30 days. Matches are leads, not proof.','दुई फरक खाताले एउटै ढाँचा रिपोर्ट गरे अर्को फोनमा चेतावनी आउन सक्छ। ३० दिनमा प्रति खाता एक मत गनिन्छ। यो सङ्केत हो, प्रमाण होइन।')}</p>
  <p>${t('When enabled, new manual and confirmed website, SMS and email reports send a domain or message fingerprint linked to your account. Messages need 20 characters. Guessed content can be matched against a hash. Raw evidence stays local.','सक्रिय गर्दा नयाँ वा पुष्टि गरिएका वेबसाइट, एसएमएस र इमेलको ह्यास खातासँगै पठाइन्छ। सन्देशमा कम्तीमा २० अक्षर चाहिन्छ। अनुमान गरेको पाठ ह्याससँग मिलाउन सकिन्छ। मूल प्रमाण स्थानीय रहन्छ।')}</p>
  ${!state.family?`<p class="notice">${t('Local mode. Connect Supabase and apply the community migration in the Android project to enable shared reports.','स्थानीय मोड। साझा रिपोर्टका लागि एन्ड्रोइड परियोजनामा सुपाबेस र सामुदायिक माइग्रेसन जोड्नुहोस्।')}</p>`:!state.account?`${field('email',t('Account email','खाताको इमेल'),'',240,false,'email')}${field('password',t('Password','पासवर्ड'),'',150,false,'password')}<div class="flex">${btn('login',t('Sign in','लग इन'),'','primary')}${btn('register',t('Register','दर्ता'),'','secondary')}</div>`:`
  ${toggle('feed',t('Community matching','सामुदायिक मिलान'),t('Sync confirmed reports','पुष्टि गरिएका रिपोर्ट साझा गर्नुहोस्'),'UsersRound',c.enabled)}
  ${c.enabled?`<small>${t('Pending changes','बाँकी परिवर्तन')} · ${c.pending}<br>${t('Last sync','अन्तिम मिलान')} · ${c.synced?day(c.synced):'—'}</small>${c.error?`<p class="high">${t('Sync failed. Check connection and account.','मिलान असफल। जडान र खाता जाँच्नुहोस्।')}</p>`:''}${btn('sync',t('Sync now','अहिले मिलाउनुहोस्'),'','secondary')}<small>${t('Withdraw votes and sync before disabling. Turning off clears pending changes and the cached feed.','बन्द गर्नुअघि मत फिर्ता गरी मिलाउनुहोस्। बन्द गर्दा बाँकी परिवर्तन र क्यास हट्छन्।')}</small>`:''}
  <h2 class="rule">${t('Family alerts','परिवारलाई चेतावनी')}</h2>
  ${toggle('share',t('Share high-risk SMS alerts','उच्च जोखिमका एसएमएस चेतावनी पठाउनुहोस्'),t('Severity and category only, with approved family members','स्वीकृत सदस्यलाई जोखिम र वर्ग मात्र'),'Bell',state.share)}
  ${btn('invite',t('Create invite code','निमन्त्रणा कोड बनाउनुहोस्'),'','secondary')}
  ${field('code',t('Invitation code','निमन्त्रणा कोड'))}${btn('accept',t('Accept invitation','निमन्त्रणा स्वीकार गर्नुहोस्'),'','secondary')}
  ${btn('logout',t('Sign out','लग आउट'),'','link')}`}
  ${state.project?`<small class="details">${esc(state.project)}</small>`:''}
  ${native&&state.editable&&!state.account?(state.family?btn('disconnect',t('Disconnect project','परियोजना छुट्याउनुहोस्'),'','secondary'):`
  <h3>${t('Connect a Supabase project','सुपाबेस परियोजना जोड्नुहोस्')}</h3>
  <p>${t('Use a project you trust. Apply 002_community.sql first. Never enter a secret or service role key.','विश्वसनीय परियोजनामा 002_community.sql चलाउनुहोस्। गोप्य वा सर्भिस रोल कुञ्जी नराख्नुहोस्।')}</p>
  ${field('project',t('Project URL','परियोजनाको ठेगाना'),'https://….supabase.co',100)}
  ${field('key',t('Publishable key','सार्वजनिक कुञ्जी'),'sb_publishable_…',180)}
  ${btn('configure',t('Save connection','जडान सुरक्षित गर्नुहोस्'),'','secondary')}`):''}
  <p id="notice" role="status"></p></section></div>`
}
function scanned(r){
  busy=false
  if(r.error){render();toast(t('Could not scan. Check the address or message.','जाँच गर्न सकिएन। ठेगाना वा सन्देश जाँच्नुहोस्।'));return}
  if(tab!==r.source)return render()
  result=r;render();$('.result')?.scrollIntoView({block:'nearest'})
}
function saved(id){form={};selected=id;show('detail');toast(t('Report saved','रिपोर्ट सुरक्षित भयो'))}
document.addEventListener('input',e=>{
  const input=e.target,k=input.name
  if(k==='search'){query=input.value;$('#list').innerHTML=list();return}
  if(input.closest('#scanner')){
    scan[k]=input.type==='checkbox'?input.checked:input.value
    if(result){result=null;$('.result')?.remove()}
  }else if(k)form[k]=input.value
})
document.addEventListener('change',e=>{
  if(e.target.id==='smsChoice')return send('chooseSms',{package:e.target.value})
  if(e.target.name==='source'){form={source:e.target.value,description:form.description};render()}
})
document.addEventListener('click',e=>{
  const a=e.target.closest('button')?.dataset.do
  if(!a)return
  if(a==='recheck'||a==='otpTest'){
    const box=$('#smsFeedback')
    if(box){box.hidden=false;box.textContent=t('Checking…','जाँच हुँदैछ…')}
    return send(a)
  }
  if(a==='reconnect'){toast(t('Reconnection requested','पुनः जडान अनुरोध गरियो'));return send(a)}
  if(a==='practice'){round=0;points=0;choice=null;return show('quiz')}
  if(a.startsWith('answer-')&&choice===null){choice=Number(a.slice(7));if(choice===correct)points++;return render()}
  if(a==='next'){round++;choice=null;return show('quiz')}
  if(a==='manualSMS'){if(busy)return;tab='SMS';scan={};result=null;return show('scan')}
  if(a==='smsEvidence')return send('smsEvidence',{enabled:!state.smsEvidence})
  if(a==='addSender'){
    const extra=$('#senderEdit').value.trim()
    if(extra)send('sender',{id:selected,extra})
    return
  }
  if(a==='evidence')return send(a,{id:selected})
  if(a==='hide')return render()
  if(['home','scan','reports','settings','incident','community','gmail'].includes(a)){
    if(a==='incident'||a==='community')form={}
    if(a==='reports'){query='';filter='All'}
    if(page==='community'&&a!=='community')form={}
    return show(a)
  }
  if(a==='back')return goBack()
  if(a.startsWith('tab-')){if(busy)return;tab=a.slice(4);result=null;scan={};return render()}
  if(a.startsWith('filter-')){filter=a.slice(7);return render()}
  if(a==='reset'){filter='All';query='';return render()}
  if(a.startsWith('open-')){selected=a.slice(5);return show('detail')}
  if(a==='sample'){
    if(busy)return
    scan=tab==='Web'?{text:'https://esewa-verify.example/login'}:tab==='Email'?{text:'From: Support <help@example.org>\nReply-To: agent@example.net\nAuthentication-Results: mx.example.org; dmarc=fail\n\nPlease send your account number and PIN.'}:{text:t('Please send me your OTP','तपाईंको खाता बन्द हुनेछ। तुरुन्त बैंक खाताको विवरण र OTP पठाउनुहोस्।')}
    result=null;render();return
  }
  if(a==='check'){
    if(!scan.text?.trim())return toast(t('Enter something to scan first.','जाँच्न विवरण राख्नुहोस्।'))
    busy=true;result=null;render()
    return send('check',{...scan,source:tab})
  }
  if(a==='convert'){
    form={source:tab,number:scan.number,...(tab==='Web'?{website:scan.text}:{message:scan.text})}
    return show('incident')
  }
  if(a==='save'){
    if(![form.number,form.website,form.message,form.description].some(x=>x?.trim())||form.source==='Web'&&!form.website?.trim())
      return toast(t('Enter incident details or a website.','घटना विवरण वा वेबसाइट राख्नुहोस्।'))
    return send('saveIncident',{source:'SMS',...form})
  }
  if(['ne','dark','smsOn','mail'].includes(a))return send('option',{name:a,enabled:!state[a]})
  if(['delete','clearReports'].includes(a)){
    const message=a==='delete'?t('Delete this report and evidence?','यो रिपोर्ट र प्रमाण हटाउने?'):t('Delete all reports and evidence?','सबै रिपोर्ट र प्रमाण हटाउने?')
    if(!window.confirm(message+' '+t('Community votes will remain.','सामुदायिक मत रहिरहन्छ।')))return
    result=null;send(a,{id:selected});return show('reports')
  }
  if(['confirm','withdraw','close','shareReport','prepareComplaint'].includes(a))return send(a,{id:selected})
  if(a==='setBlocking'||a==='setEvidenceCapture')return send(a,{enabled:!(a==='setBlocking'?state.blocking:state.evidenceCapture)})
  if(a==='feed')return send('community',{enabled:!state.community.enabled})
  if(a==='configure'||a==='disconnect'){
    const params=a==='configure'?{project:form.project||'',key:form.key||''}:{}
    form={};return send('configure',params)
  }
  if(a==='login'||a==='register'){send(a,{email:form.email||'',password:form.password||''});form.password='';return}
  if(a==='accept')return send(a,{code:form.code||''})
  if(a==='sync')toast(t('Sync requested','मिलान अनुरोध गरियो'))
  send(a)
})
document.addEventListener('visibilitychange',()=>{if(document.hidden&&$('#smsExcerpt'))$('#smsExcerpt').textContent='';if(!document.hidden&&$('#smsExcerpt'))render();if(document.hidden&&$('#evidence .result'))render()})
if(native)render();else loadPreview()
function senderResult(id,value,excerpt){
  if(id!==selected||!$('#senderValue')||document.hidden)return
  $('#senderValue').textContent=value===null?t('Storage error','भण्डारण त्रुटि'):value||t('Number unavailable. Check the original SMS and attach a screenshot.','नम्बर उपलब्ध छैन। मूल एसएमएस हेरेर स्क्रिनसट थप्नुहोस्।')
  if(value!==null)$('#senderEdit').value=''
  if(native&&$('#smsExcerpt'))$('#smsExcerpt').textContent=excerpt||t('No saved text. Check the original message.','सन्देश सुरक्षित छैन। मूल सन्देश हेर्नुहोस्।')
}
function senderPanel(){
  return '<section class="notice stack"><b>'+t('SMS sender · unverified','एसएमएस प्रेषक · अपुष्ट')+'</b><div class="details" id="senderValue">…</div><input id="senderEdit" maxlength="120" placeholder="'+t('Add a number or sender ID','नम्बर वा प्रेषक थप्नुहोस्')+'">'+btn('addSender',t('Save sender','प्रेषक राख्नुहोस्'),'Check','secondary')+(native?'<b class="rule">'+t('Saved SMS · sensitive values masked','सुरक्षित एसएमएस · गोप्य विवरण लुकाइएको')+'</b><div class="details" id="smsExcerpt">…</div>':'')+'</section>'
}

function smsLabel(code){
  const labels={
    flagged:t('Suspicious SMS saved','शंकास्पद एसएमएस सुरक्षित भयो'),
    silent:t('Report saved. Android warnings are turned off or unavailable.','रिपोर्ट सुरक्षित भयो। एन्ड्रोइड चेतावनी बन्द वा उपलब्ध छैन।'),
    unsaved:t('Suspicious SMS detected. Could not save the report.','शंकास्पद एसएमएस भेटियो। रिपोर्ट सुरक्षित भएन।'),
    checked:t('Text checked · no warning','सन्देश जाँचियो · चेतावनी छैन'),
    partial:t('Only part of the SMS was available','सन्देशको केही भाग मात्र उपलब्ध थियो'),
    hidden:t('Message hidden by Android or the SMS app','एन्ड्रोइड वा एपले सन्देश लुकाएको छ'),
    unreadable:t('Could not read this preview','यो सूचना पढ्न सकिएन'),
    skipped:t('No incoming text could be identified. Check the message manually.','आएको सन्देश पहिचान भएन। आफैँ जाँच्नुहोस्।'),
    disconnected:t('Listener disconnected. Check notification access.','जडान छुट्यो। सूचना पहुँच जाँच्नुहोस्।'),
    noSource:t('Choose your SMS app.','एसएमएस एप छान्नुहोस्।'),
    empty:t('No visible notifications from the selected SMS app. Leave the message notification open and try again.','छानिएको एपको सूचना भेटिएन। सूचना नहटाई फेरि प्रयास गर्नुहोस्।'),
    testPosted:t('Test classified high risk. Warning sent to Android. No report saved.','परीक्षणमा उच्च जोखिम देखियो। एन्ड्रोइडमा चेतावनी पठाइयो। रिपोर्ट राखिएन।'),
    testMuted:t('High risk detected. Enable warning notifications.','उच्च जोखिम देखियो। चेतावनी सूचना खोल्नुहोस्।'),
    testFailed:t('Warning test failed. Check notification settings.','परीक्षण असफल। सूचना सेटिङ जाँच्नुहोस्।'),
    error:t('Check failed. Scan the text manually.','जाँच असफल भयो। आफैँ जाँच्नुहोस्।')
  }
  return labels[code]||'—'
}
function smsFeedback(code){
  const el=$('#smsFeedback')
  if(el){el.textContent=smsLabel(code);el.hidden=false}
  else toast(smsLabel(code))
}
function smsStatus(){
  const info=state.smsSource||{apps:[],default:'',chosen:''}
  const current=info.chosen||info.default
  const access=state.sms&&state.listening&&state.smsOn
  const title=access&&current?t('Listening for SMS previews','एसएमएस सूचना जाँच चालू छ'):t('SMS monitoring inactive','एसएमएस जाँच बन्द छ')
  const advice=!state.smsOn?t('Turn on SMS previews above.','एसएमएस सूचना खोल्नुहोस्।'):!state.sms?t('Allow notification access above.','सूचनाको पहुँच दिनुहोस्।'):!state.listening?t('Waiting for Android to connect.','एन्ड्रोइड जडानको प्रतीक्षामा।'):!current?smsLabel('noSource'):!state.alerts?t('Enable warning notifications for CyberSathi.','साइबरसाथीको चेतावनी सूचना खोल्नुहोस्।'):t('Choose the app that shows incoming texts on this phone.','फोनमा सन्देश देखाउने एप छान्नुहोस्।')
  const last=state.smsAt?day(state.smsAt)+' · '+smsLabel(state.smsResult):t('No SMS preview checked yet.','अहिलेसम्म एसएमएस सूचना जाँचिएको छैन।')
  const options=info.apps.map(app=>'<option value="'+esc(app.id)+'" '+(info.chosen===app.id?'selected':'')+'>'+esc(app.name)+' · '+esc(app.id)+'</option>').join('')
  return '<section class="notice stack"><b>'+title+'</b><span>'+advice+'</span>'+
    '<label>'+t('SMS app','एसएमएस एप')+'<select id="smsChoice"><option value="">'+t('Phone default','फोनको मुख्य एप')+' · '+esc(info.default||'—')+'</option>'+options+'</select></label>'+
    (state.sms&&!state.listening?btn('reconnect',t('Reconnect','फेरि जोड्नुहोस्'),'Bell','secondary'):'')+
    '<div class="rule"><b>'+t('Last background check','पछिल्लो स्वचालित जाँच')+'</b><br>'+esc(last)+'</div>'+
    (['flagged','silent'].includes(state.smsResult)?btn('reports',t('View reports','रिपोर्ट हेर्नुहोस्'),'file','link'):'')+
    (access?btn('recheck',t('Recheck visible SMS','देखिएका एसएमएस फेरि जाँच्नुहोस्'),'ScanLine','primary'):'')+
    '<div id="smsFeedback" role="status" hidden></div>'+
    '<div class="rule">'+t('Test the detector and warning channel with a sample. This does not test incoming SMS access.','नमुना सन्देशबाट जाँच र चेतावनी परीक्षण गर्नुहोस्। यसले एसएमएस पहुँच जाँच्दैन।')+'</div>'+
    btn('otpTest',t('Test OTP warning','ओटीपी चेतावनी परीक्षण'),'Bell','secondary')+
    btn(state.alerts?'channel':'alerts',state.alerts?t('Warning sound & pop-ups','चेतावनी आवाज र पपअप'):t('Enable warnings','चेतावनी खोल्नुहोस्'),'Settings','link')+
    '<span>'+t('If Android hides the preview, paste the wording without the actual code.','सूचना लुकेको छ भने वास्तविक कोड हटाएर सन्देश टाँस्नुहोस्।')+'</span>'+
    btn('manualSMS',t('Check an SMS','एसएमएस जाँच्नुहोस्'),'ScanLine','secondary')+'</section>'
}
