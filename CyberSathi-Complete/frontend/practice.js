let correct=0,round=0,points=0,choice=null
function quiz(){
  const cases=[
    ['Aama, mero naya number ho. Turuntai paisa pathaunu.',t('Call their saved number','पहिलेको नम्बरमा फोन गर्ने'),t('Send a small amount','थोरै पैसा पठाउने'),0,t('A new number and pressure to pay can signal impersonation.','नयाँ नम्बर र हतारमा पैसा माग्नु नक्कली पहिचानको सङ्केत हुन सक्छ।')],
    [t('Your account will be frozen. Send the OTP now.','तपाईंको बैंक खाता रोक्का हुँदैछ। तुरुन्त OTP पठाउनुहोस्।'),t('Reply with the code','कोड पठाउने'),t('Call the bank directly','बैंकमा आफैँ फोन गर्ने'),1,t('Keep one-time codes private. Use the number on your bank card.','ओटीपी कसैलाई नदिनुहोस्। कार्डमा भएको नम्बर प्रयोग गर्नुहोस्।')],
    [t('Which address is under the Nepal Police domain?','कुन ठेगाना नेपाल प्रहरीको डोमेनमा पर्छ?'),'nepalpolice.gov.np.example','cyberbureau.nepalpolice.gov.np',1,t('Check the end of the hostname. An extra suffix changes who controls it.','होस्टको अन्तिम भाग जाँच्नुहोस्। थपिएको भागले मालिक फरक हुन सक्छ।')],
    [t('You won Rs 50,000. Pay a fee to collect it.','तपाईंले रु ५०,००० जित्नुभयो। लिन शुल्क तिर्नुहोस्।'),t('Decline the payment','भुक्तानी नगर्ने'),t('Pay the fee','शुल्क तिर्ने'),0,t('An advance fee for an unexpected prize is a common scam.','अप्रत्याशित पुरस्कारका लागि शुल्क माग्नु ठगीको सङ्केत हो।')],
    [t('A buyer asks you to scan a QR and enter your PIN to get paid.','खरिदकर्ताले पैसा लिन क्यूआर स्क्यान गरेर पिन राख्न भन्छन्।'),t('Approve the request','स्वीकृत गर्ने'),t('Check your wallet independently','आफ्नो वालेट आफैँ जाँच्ने'),1,t('A PIN may authorize an outgoing payment.','पिनले तपाईंको खाताबाट पैसा पठाउन सक्छ।')],
    [t('An unexpected bank code arrives while a stranger is on the phone.','अपरिचित व्यक्तिसँग कुरा गर्दा बैंकको कोड आयो।'),t('Keep it private and review activity','गोप्य राख्ने र खाता जाँच्ने'),t('Read it to the caller','फोनमा सुनाउने'),0,t('Someone may be trying to access your account. Open the official app.','कसैले खाता खोल्न खोजेको हुन सक्छ। आधिकारिक एप खोल्नुहोस्।')],
    [t('A recruiter guarantees a job if you pay a deposit today.','आज धरौटी दिए रोजगारी पक्का भन्ने प्रस्ताव आयो।'),t('Verify the company independently','कम्पनीबारे छुट्टै बुझ्ने'),t('Pay today','आजै तिर्ने'),0,t('Urgency and advance fees can signal a fake job.','हतार र अग्रिम शुल्क नक्कली रोजगारीका सङ्केत हुन्।')],
    [t('A caller wants remote access to fix your account.','फोन गर्नेले खाता मिलाउन फोनको नियन्त्रण माग्छ।'),t('Install their app','उनको एप राख्ने'),t('Hang up and contact official support','फोन राखेर आधिकारिक सहायता लिने'),1,t('Remote access may expose your banking controls.','टाढाबाट नियन्त्रण गर्दा बैंकको विवरण देखिन सक्छ।')]
  ]
  if(round===cases.length)return heading(t('Practice complete','अभ्यास सकियो'))+`<div class="card stack"><h2>${points} / ${cases.length} ${t('correct','सही')}</h2>${btn('practice',t('Try again','फेरि प्रयास'),'Play','primary')}${btn('home',t('Home','गृह'),'House','link')}</div>`
  const [msg,a,b,right,why]=cases[round],answered=choice!==null
  correct=right
  return heading(t('Spot the scam','ठगी चिन्नुहोस्'))+`<section class="card stack"><div class="row"><small>${t('Fictional example','काल्पनिक उदाहरण')} · ${round+1} / ${cases.length}</small><small>${t('Score','अङ्क')} · ${points}</small></div>
    <progress class="full" style="accent-color:var(--accent)" value="${round+(answered?1:0)}" max="${cases.length}"></progress>
    <h2>${msg}</h2><p>${t('What would you do?','तपाईं के गर्नुहुन्छ?')}</p>
    ${[a,b].map((answer,i)=>btn('answer-'+i,answer,answered&&right===i?'Check':'',answered&&right===i?'primary':'secondary',answered?'disabled':'')).join('')}
    ${answered?`<div class="notice"><b>${right===choice?t('Correct','सही'):t('Take another look','फेरि हेर्नुहोस्')}</b><br>${why}</div>${btn('next',t('Continue','अगाडि')+icons.MoveRight,'','primary')}`:''}</section>`
}
function evidence(id,record){
  if(selected!==id||!$('#evidence'))return
  const fields={number:t('Sender','प्रेषक'),website:t('Website','वेबसाइट'),message:t('Message','सन्देश'),description:t('Notes','टिप्पणी')}
  $('#evidence').innerHTML=`<div class="result stack">${Object.entries(fields).filter(([k])=>record[k]).map(([k,v])=>`<div><b>${v}</b><p class="details">${esc(record[k])}</p></div>`).join('')||t('No readable evidence for this incident. Only the summary is available.','प्रमाण उपलब्ध छैन। सारांश मात्र हेर्न सकिन्छ।')}${btn('hide',t('Hide details','विवरण लुकाउनुहोस्'),'','link')}</div>`
}
