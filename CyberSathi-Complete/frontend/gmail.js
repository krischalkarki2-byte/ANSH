function gmailLink(){
  if(!native)return ''
  const g=state.gmail||{}
  return row('gmail',t('Gmail protection','जिमेल सुरक्षा'),g.busy?t('Checking inbox…','जाँच हुँदैछ…'):g.on?g.status==='ok'?t('View recent checks','हालका जाँच हेर्नुहोस्'):t('Review connection','जडान हेर्नुहोस्'):t('Connect with Google','गुगलसँग जोड्नुहोस्'),'Email')
}
function gmail(){
  const g=state.gmail||{}, list=[...(g.items||[])].sort((a,b)=>b.time-a.time)
  const statuses={
    off:t('Connect Gmail','जिमेल जोड्नुहोस्'),
    busy:t('Checking your inbox…','इमेल जाँच हुँदैछ…'),
    ok:t('Inbox checked','जाँच पूरा भयो'),
    more:t('More changes waiting. Check again to continue.','थप इमेल छन्। फेरि जाँच गर्नुहोस्।'),
    muted:t('Check completed. Alerts unavailable.','जाँच भयो। सूचना उपलब्ध छैन।'),
    config:t('Google access unavailable. Check Play services, Gmail API, Android OAuth registration and test users.','गुगल पहुँच भएन। Play services, Gmail API, OAuth र परीक्षण प्रयोगकर्ता जाँच्नुहोस्।'),
    auth:t('Google permission needed. Connect again.','गुगल अनुमति चाहिन्छ। फेरि जोड्नुहोस्।'),
    network:t('Connection interrupted. Try again online.','इन्टरनेट जोडेर फेरि प्रयास गर्नुहोस्।'),
    cancelled:t('Google sign-in cancelled','गुगल लगइन रद्द भयो'),
    quota:t('Gmail limit reached. Try again later.','जिमेल सीमा पुग्यो। पछि प्रयास गर्नुहोस्।'),
    error:t('Check incomplete. Try again.','जाँच अधुरो छ। फेरि प्रयास गर्नुहोस्।')
  }
  const wait=g.busy?'disabled':''
  const warnings=list.filter(x=>['high','review'].includes(x.risk)).length
  const auth=v=>v==='pass'?t('Pass','सफल'):v==='fail'?t('Fail','असफल'):t('Unknown','अज्ञात')
  const chip=(k,v)=>'<span><small>'+k+'</small><b class="'+(v==='pass'?'low':v==='fail'?'high':'muted')+'">'+auth(v)+'</b></span>'
  return heading(t('Gmail protection','जिमेल सुरक्षा'))+`<div class="stack mail">
  <section class="card stack mailtop">
    <div class="title">${icons.Email}<div class="eyebrow">${t('Private inbox checks','निजी इमेल जाँच')}</div></div>
    <h2 role="status">${statuses[g.status]||statuses.off}</h2>
    ${g.on?`<div><b>${esc(g.account)}</b><p>${t('Last check','अन्तिम जाँच')} · ${g.last?day(g.last):'—'}</p></div>
    <div class="mailstats"><div><b>${list.length}</b><small>${t('Recent checks','हालका जाँच')}</small></div><div><b class="review">${warnings}</b><small>${t('Need review','हेर्न बाँकी')}</small></div></div>
    ${!g.scheduled?'<p class="high">'+t('Background checks unavailable. Use Check now.','स्वचालित जाँच भएन। अहिले जाँच्नुहोस्।')+'</p>':''}
    ${g.gap?'<p class="review">'+t('Gmail history expired. Only the latest five were recovered. Some messages may be missing.','पुरानो विवरण सकियो। पछिल्ला पाँच मात्र जाँचिए।')+'</p>':''}
    ${btn('gmailCheck',t('Check now','अहिले जाँच्नुहोस्'),'ScanLine','primary',wait)}`:
    `<p>${t('Google grants read-only access to the whole mailbox. CyberSathi checks the latest five inbox messages, then new arrivals. It cannot send, delete or mark mail as read.','गुगलले पूरै मेलबक्स पढ्ने अनुमति दिन्छ। सुरुमा पछिल्ला पाँच र त्यसपछि नयाँ इमेल जाँचिन्छ। इमेल पठाउने, मेट्ने वा पढेको बनाउने अधिकार हुँदैन।')}</p>
    <p>${t('Checks run on this phone. It keeps up to 25 encrypted summaries and saves warning reasons in Reports. No email text goes to the community feed.','जाँच फोनमै हुन्छ। बढीमा २५ जाँच सारांश इन्क्रिप्ट गरेर राखिन्छन्। चेतावनीका कारण रिपोर्टमा रहन्छन्। इमेल सामुदायिक रिपोर्टमा जाँदैन।')}</p>`}
    ${!g.on||['config','auth','cancelled'].includes(g.status)?btn('gmailConnect',t('Connect with Google','गुगलसँग जोड्नुहोस्'),'Email','primary',wait):''}
    <small>${t('Works when Gmail notifications are off. Android schedules checks about every 15 minutes and may delay them.','जिमेलको सूचना बन्द भए पनि चल्छ। करिब १५ मिनेटमा जाँच हुन्छ। एन्ड्रोइडले ढिलो गर्न सक्छ।')}</small>
    ${g.on?'':`<details><summary>${t('Google setup details','गुगल सेटअप विवरण')}</summary><p>np.cybersathi.app</p><small>SHA-1 · ${esc(g.sha)}</small></details>`}
  </section>
  ${g.on?`<section class="card stack">
    <h2>${t('Private alerts','निजी सूचना')}</h2>
    <p>${t('CyberSathi hides the sender, subject and message in notifications. Gmail controls its own notifications.','सूचनामा नाम, विषय वा इमेल देखिँदैन। जिमेलको सूचना छुट्टै हो।')}</p>
    ${toggle('gmailAll',t('Notify for all new mail','हरेक नयाँ इमेलको सूचना'),t('Off means warnings only','बन्द हुँदा चेतावनी मात्र'),'Bell',g.all)}
    ${row(g.allowed?'gmailChannel':'alerts',g.allowed?t('Alert settings','सूचना सेटिङ'):t('Enable notifications','सूचना खोल्नुहोस्'),g.allowed?t('Sound and pop-ups','ध्वनि र पपअप'):t('Android notifications are off','सूचना बन्द छ'),'Bell')}
    ${!g.allowed?btn('gmailChannel',t('Check email alert channel','इमेल सूचना हेर्नुहोस्'),'','link'):''}
  </section>
  <section class="card stack"><h2>${t('Recent mail','हालका इमेल')}</h2>
    <p>${t('DMARC checks the From domain. SPF checks sending servers and DKIM checks signatures. These are reported header results. A pass cannot prove the person or the request is genuine.','DMARC ले डोमेन, SPF ले सर्भर र DKIM ले हस्ताक्षर जाँच्छ। हेडरमा सफल देखिए पनि व्यक्ति वा अनुरोधको ग्यारेन्टी हुँदैन।')}</p>
    ${list.length?list.map(m=>`<details class="mailitem"><summary>
      <span class="mailhead"><b>${esc(m.domain)||t('Unknown domain','अज्ञात डोमेन')}</b><span class="badge ${esc(m.risk)}">${risk(m.risk)}</span></span>
      <small>${m.time?day(m.time)+' · ':''}${m.dmarc==='pass'?t('Domain passed DMARC','डोमेन DMARC सफल'):m.dmarc==='fail'?t('DMARC failed','DMARC असफल'):t('Domain unverified','डोमेन अप्रमाणित')}</small></summary>
      <div class="mailstats">${chip('SPF',m.spf)}${chip('DKIM',m.dkim)}${chip('DMARC',m.dmarc)}</div>
      ${m.partial?'<p class="review">'+t('Only part of this email could be checked.','इमेलको केही भाग मात्र जाँच भयो।')+'</p>':''}
      ${(m.reasons||[]).map(s=>'<p>'+localize(s)+'</p>').join('')}
    </details>`).join(''):'<p>'+t('No inbox messages checked yet.','इमेल जाँच भएको छैन।')+'</p>'}
    <small>${t('Links are assessed without opening them. Attachments are not scanned.','लिङ्क नखोली जाँच गरिन्छ। संलग्न फाइल जाँचिँदैन।')}</small>
    ${warnings?btn('reports',t('View reports','रिपोर्ट हेर्नुहोस्'),'file','secondary'):''}
  </section>
  <section class="card stack"><details><summary>${t('Disconnect Gmail','जिमेल छुटाउनुहोस्')}</summary>
    <p>${t('Stops checks and removes inbox summaries. Saved reports remain. Revoke Google access separately in your Google Account.','जाँच रोकिन्छ र सारांश हट्छन्। रिपोर्ट बाँकी रहन्छन्। गुगल खाताबाट छुट्टै अनुमति हटाउनुहोस्।')}</p>
    ${btn('gmailDisconnect',t('Disconnect on this phone','यो फोनबाट छुटाउनुहोस्'),'','secondary',wait)}
  </details></section>`:''}
  ${btn('gmailPermissions',t('Manage Google permissions','गुगल अनुमति मिलाउनुहोस्'),'','link')}
  </div>`
}
