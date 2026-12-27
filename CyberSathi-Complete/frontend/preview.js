// Standalone browser preview. No native permissions, remote service or evidence store.
function loadPreview(){
  try{Object.assign(state,JSON.parse(sessionStorage.getItem('cs_preview')||'{}'))}catch{}
  render()
}
function persist(){
  try{sessionStorage.setItem('cs_preview',JSON.stringify({dark:state.dark,ne:state.ne,reports:state.reports}))}catch{}
  render()
}
async function preview(action,d){
  if(action==='option'&&['ne','dark'].includes(d.name)){state[d.name]=d.enabled;return persist()}
  if(['check','saveIncident'].includes(action)){
    try{
      const manual=action==='saveIncident',s=d.source
      const text=(manual?(s==='Web'?d.website:d.message||d.description||d.number):d.text).trim()
      const reasons=[]
      let domain='',high=false
      if(s==='Web'){
        const url=new URL(text.includes('://')?text:'https://'+text)
        domain=url.hostname.toLowerCase().replace(/\.$/,'')
        if(!domain.includes('.')||!['https:','http:'].includes(url.protocol))throw Error()
        if(url.username||url.password){reasons.push('User information obscures the destination');high=true}
        if(url.protocol==='http:')reasons.push('Unencrypted HTTP')
        if(/\.gov\.np\.|(?:verify|login|secure|claim|kyc)[.-].*(?:login|verify|kyc)|(?:esewa|paypal|khalti)-(?:verify|claim|login)|xn--.*login/.test(domain)){
          high=true;reasons.push('Suspicious domain structure or account request.')
        }
      }else{
        const body=((d.subject||'')+' '+text).toLowerCase().replace(/\bo[._ -]*t[._ -]*p\b/g,'otp')
        const parts=body.split(/[.!?।\n]/)
        if(parts.some((c,i)=>!/(never|do not|don't|we will send you|नदिनु|नपठा|napatha|nagar)/.test(c)&&/(send|share|tell|reply|read back|forward|dinus|pathau|बताउ|पठा)/.test(c)&&(/(otp|one.time code|verification code|security code|ओटिपी|कोड)/.test(c)||i>0&&/code|otp/.test(parts[i-1])&&/\bit\b/.test(c)))){
          high=true;reasons.push('Asks you to send or reveal a verification code')
        }
        if(body.split(/[.!?।\n]/).some(c=>!/(never|do not|don't|we will send you|नदिनु|नपठा|napatha|nagar)/.test(c)&&/(send|give|enter|provide|share|pathau|dinus|दिनु|पठा)/.test(c)&&/(\botp\b|password|\bpin\b|cvv|account number|bank (ko )?(account )?details|card information|बैंक|खाता|ओटीपी)/.test(c))){
          high=true;reasons.push('Request for confidential banking details or a private code')
        }
        if(/free (gift|recharge)|claim your prize|instant loan|guaranteed income/.test(body))reasons.push('Possible promotional spam requesting action')
        if(s==='Email'){
          const from=/(?:^|\n)\s*from:.*@([\w.-]+)/i.exec(body)?.[1]||d.number?.split('@')[1]
          const reply=/^reply-to:.*@([\w.-]+)/im.exec(body)?.[1]
          if(reply&&from&&from!==reply)reasons.push('From and Reply-To use different domains')
          if(/(spf|dkim|dmarc)=(soft)?fail/i.test(body))reasons.push('Supplied header reports an email authentication failure')
          if(/\.(exe|apk|scr|bat|cmd)\b/.test(body))reasons.push('Potentially executable attachment or download')
          high=high||reasons.length>1
        }
      }
      const norm=domain||text.toLowerCase().replace(/\s+/g,' ').replace(/[0-9०-९]{3,}/g,'#')
      const data=new TextEncoder().encode(s+'|'+norm)
      const id=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',data)),b=>b.toString(16).padStart(2,'0')).join('')
      const old=state.reports.find(x=>x.id===id)
      if(old?.confirmed)reasons.push('Matches a previously reported pattern')
      const r={source:s,domain,dns:'off',risk:high?'high':manual||reasons.length?'review':'low',details:manual?'Reported by you. Verify independently.':reasons.join('\n')}
      if(manual||reasons.length){
        r.id=id
        const now=Date.now(),row={...r,id,numbers:[...new Set([...(old?.numbers||[]),d.number].filter(Boolean))],first:old?.first||now,time:now,count:(old?.count||0)+1,confirmed:manual||old?.confirmed}
        if(old?.risk==='high'&&!high){row.risk='high';row.details=old.details}
        state.reports=[row,...state.reports.filter(x=>x.id!==id)].slice(0,200)
        persist()
      }
      if(manual)saved(id);else scanned(r)
    }catch{if(action==='check')scanned({error:true});else response('','incident')}
    return
  }
  const row=state.reports.find(r=>r.id===d.id)
  if(action==='sender'&&row){
    if(d.extra){row.numbers=[...new Set([...(row.numbers||[]),d.extra])];persist()}
    return senderResult(d.id,(row.numbers||[]).join('\n'))
  }
  if(action==='clearReports')state.reports=[]
  else if(action==='delete')state.reports=state.reports.filter(r=>r.id!==d.id)
  else if(action==='close')row.closed=!row.closed
  else if(['confirm','withdraw'].includes(action))row.confirmed=action==='confirm'
  else if(action==='openBureau')window.open('https://cyberbureau.nepalpolice.gov.np/report-cyber-crime/','_blank','noopener')
  else if(action==='prepareComplaint'||action==='shareReport'){
    const msg=['CyberSathi · '+source(row.source),day(row.time),action==="prepareComplaint"&&row.numbers?.join("\n"),row.domain,localize(row.details),'×'+row.count].filter(Boolean).join('\n')
    window.prompt(t('Preview summary. Copy to review.','सारांश प्रतिलिपि गर्नुहोस्।'),msg)
  }else return toast(t('Available in the Android app.','एन्ड्रोइड एपमा उपलब्ध छ।'))
  persist()
}
