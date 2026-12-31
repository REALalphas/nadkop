'use strict';
'require view';
'require rpc';
'require ui';
'require poll';
'require form';
'require network';
'require tools.widgets as widgets';
'require nadkop.picker as picker';

var api = {};
[['get', []], ['validate',['config', 'mode']], ['status', []], ['identity', []], ['save', ['config', 'nodes', 'revision']],
 ['geodata', ['set', 'query', 'offset', 'limit']], ['updategeo', ['geodata', 'action']], ['update', ['action']], ['probe', ['refs', 'mode', 'url']], ['check_exit', ['refs', 'mode', 'url']], ['test_dns', ['url', 'upstream', 'ipv6']], ['trace', ['target', 'network', 'port', 'protocol', 'config']], ['zaprettune', ['action','wan','targets','protocols','revision','job','strategy']], ['import', ['content']], ['addsource', ['content', 'revision', 'options']], ['nodes', []], ['check', []], ['service', ['action']]].forEach(function(m) {
 api[m[0]] = rpc.declare({ object: 'nadkop', method: m[0], params: m[1], expect: { '': {} }, nobatch: m[0] === 'probe' || m[0] === 'check_exit' || m[0] === 'test_dns' || m[0] === 'trace' || m[0] === 'zaprettune' || m[0] === 'update', reject: true });
});

function checked(promise) {
 return promise.then(function(result) {
  if (result.error) {var err=new Error(result.message||result.error);if(Number.isInteger(result.ruleIndex)){err.ruleIndex=result.ruleIndex;err.field=result.field||'matchers';}throw err;}
  return result;
 });
}
function input(value, change, type) {
 return E('input', { 'class': 'cbi-input-text', type: type || 'text', value: value == null ? '' : value,
  input: function(ev) { change(ev.target.value); } });
}
function area(value, change, rows) {
 return E('textarea', { 'class': 'cbi-input-textarea', rows: rows || 4,
  input: function(ev) { change(ev.target.value); } }, [value || '']);
}
function help(title, text) {
 return E('span', { 'class': 'cbi-tooltip-container nk-help', tabindex: '0',
  'aria-label': 'Help: ' + title, 'data-tooltip': text }, ['?']);
}
var fieldID = 0;
function field(title, control, text) {
 var id = 'nk-field-' + (++fieldID);
 if (control.matches('input,textarea,select')) { control.id = id; control.setAttribute('aria-label', title); }
 return E('div', { 'class': 'cbi-value', 'data-rule-field':({'Domains':'domains','IP / CIDR':'ips','Sets':'sets','Lists':'lists','Network':'network','Ports':'ports','Zapret L7 protocols':'zapretL7','Action':'action','Condition':'matchers','Check URL':'url','Server selection':'selection'}[title]||null) }, [E('label', { 'class': 'cbi-value-title', 'for': control.id || null }, [
  title, text ? help(title, text) : ''
 ]), E('div', { 'class': 'cbi-value-field' }, [control])]);
}
function select(value, options, change) {
 var el = E('select', { 'class': 'cbi-input-select', change: function(ev) { change(ev.target.value); } },
  options.map(function(o) { return E('option', { value: o[0], selected: o[0] === value ? '' : null }, [o[1]]); }));
 el.value = value;
 return el;
}
function button(text, action, primary) {
 return E('button', { 'class': 'cbi-button ' + (primary ? 'cbi-button-apply' : 'cbi-button-neutral'),
  type: 'button', click: action }, [text]);
}
function words(text) {
 return text.split(/[\s,]+/).filter(Boolean).map(function(value) {
  var host = value;
  if (/^(?:https?:)?\/\//i.test(value)) {
   try { host = new URL(value.replace(/^\/\//,'https://')).hostname; }
   catch (e) { host = value.replace(/^(?:https?:)?\/\//i,'').split(/[/?#]/)[0].replace(/:\d+$/,''); }
  } else if (!/^domain:/i.test(value)) {
   host = value.split(/[/?#]/)[0].replace(/:\d+$/,'');
  }
  host = host.toLowerCase();
  var stripped = host.replace(/^(?:domain:|\*\.|\.)/,'').replace(/\.$/,'');
  return stripped && /^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(stripped) && stripped.indexOf('..') < 0 ? stripped : host;
 }).filter(Boolean);
}

return view.extend({
 handleSave: null, handleSaveApply: null, handleReset: null,
 load: function() { return Promise.all([checked(api.get()), checked(api.status()),
  checked(api.identity()).catch(function(err) { return { error: err.message }; }), network.getDevices()]); },
 render: function(data) {
  var editorView = this;
  var savedState = JSON.parse(JSON.stringify(data[0]));
  var config = data[0].config, revision = data[0].revision;
  var identity = data[2] || {};
  var nodesText = JSON.stringify(data[0].nodes, null, 2), nodeTags = data[0].servers || [];
  config.picker = config.picker || {};
  config.picker.pinned = config.picker.pinned || []; config.picker.order = config.picker.order || [];
  var geoCatalogue = null, geoSettingsBox = E('div',{'class':'nk-geo-settings'}), listSettingsBox = E('div',{'class':'nk-list-settings'}), listUpdateStatus = E('small',{role:'status'});
  var probeQueue = [], probeRunning = false;
  var ruleViews = new WeakMap(), savedRuleViews = {}, savedServerViews = {};
  try { savedRuleViews = JSON.parse(localStorage.getItem('nadkop.rules.collapsed.v1') || '{}'); if (!savedRuleViews || typeof savedRuleViews !== 'object') savedRuleViews = {}; } catch (e) {}
  try { savedServerViews = JSON.parse(localStorage.getItem('nadkop.servers.collapsed.v1') || '{}'); if (!savedServerViews || typeof savedServerViews !== 'object') savedServerViews = {}; } catch (e) {}
  var selectedRule = -1, poolQuery = '', poolSource = '', onlyPinned = false;
  config.sources = config.sources || []; config.rules = config.rules || []; config.lists = config.lists || [];
  config.zapretArgs = config.zapretArgs || [];
  config.zapretUdpArgs = config.zapretUdpArgs || [];
  config.updates = config.updates || {};
	config.transparent = config.transparent || { enabled:false, interfaces:[], ipv6:true, killSwitch:true };
	function networkValue(key,value) { config.transparent[key]=value;changed(); }
  var deviceMap = new form.JSONMap({ settings:{} });
  var deviceSection = deviceMap.section(form.NamedSection,'settings','settings');
  function deviceSelector(key,value,multiple,change) {
   var option=deviceSection.option(widgets.DeviceSelect,key);
   option.devices=data[3]||[];option.networks=null;option.multiple=multiple;option.noaliases=true;option.optional=true;
   var control=option.renderWidget('settings',0,value);
   control.setAttribute('aria-label',multiple?'Home network devices':'Internet uplink device');
   control.addEventListener('cbi-dropdown-change',function(ev){
    var selected=ev.detail.instance.getValue();change(multiple?selected||[]:selected||'');
   });
   return control;
  }
  function settingField(title,control,description) {
   var row=field(title,control);
   if(description)row.querySelector('.cbi-value-field').appendChild(E('p',{'class':'cbi-value-description'},[description]));
   return row;
  }
  function settingsSection(title,description,content) {
   return E('section',{'class':'cbi-section nk-settings-section'},[E('h3',{},[title]),description?E('p',{},[description]):''].concat(content));
  }
  config.sources.forEach(function(s) { s._headers = JSON.stringify(s.headers || {}, null, 2); });
  var statusBox = E('small', { role: 'status' }), sourceBox = E('div'), ruleBox = E('div', { 'class': 'nk-rule-list' });
  var diagnosticBox = E('div', { 'class': 'nk-diagnostics', 'aria-live': 'polite' });
  var shadowingBox = E('div', { 'class': 'nk-shadowing', 'aria-live': 'polite', hidden: '' });
  var runtimeBox = E('ul', { 'class':'nk-runtime-checks', 'aria-live':'polite' });
  var countersBox = E('div', { 'class': 'nk-counters', 'aria-live': 'polite' });
  var countersRendered = '';
  var serviceControls = E('div', { 'class': 'nk-toolbar' }), serviceInfo = E('div');
  var poolList = E('div', { 'class': 'nk-picker-list' });
  var poolTarget = E('small', { 'class': 'nk-picker-target', role: 'status' });
  var poolCount = E('small', { 'class': 'nk-picker-caption' });
  var poolFilters = E('div', { 'class': 'nk-picker-filters' });
  var dirty = E('small', { role: 'status', 'aria-live': 'polite' }, ['Saved']), busy = false;
  var validationAttempted=false, editRevision=0;
  var shadowTimer=null, shadowToken=0, lastShadowing=[];
  var draftDirty = false;
  var draftObserver = new MutationObserver(function() {
   if (!root.isConnected) draftState(false);
  });
  function beforeUnload(ev) {
   if (!draftDirty || !root.isConnected) return;
   ev.preventDefault(); ev.returnValue = '';
  }
  function draftState(value) {
   draftDirty = value;
   window.removeEventListener('beforeunload', beforeUnload);
   draftObserver.disconnect();
   if (value) {
    window.addEventListener('beforeunload', beforeUnload);
    draftObserver.observe(document.documentElement, {childList:true,subtree:true});
   }
   resetButton.disabled = busy || !value;
   if (Object.prototype.hasOwnProperty.call(resetButton, '_nadkopDisabled')) resetButton._nadkopDisabled = !value;
  }
  var resetButton = button('Discard changes', function() {
   if (busy || !draftDirty) return;
   ui.showModal('Discard changes?', [E('p', {}, ['Return to the last saved state?']), E('div', { 'class':'right' }, [
    button('Cancel', function() { ui.hideModal(); }),
    button('Discard', function() {
     ui.hideModal();
     if (busy || !draftDirty) return;
     clearTimeout(shadowTimer); shadowToken++;
     config.rules.forEach(function(rule) {
      var state = ruleView(rule); clearTimeout(state.probeTimer); state.probe = null;
     });
     probeQueue = []; draftState(false);
     if (poll.remove) { poll.remove(pollStatus); poll.remove(pollTune); poll.remove(pollUpdate); }
     var replacement = editorView.render([JSON.parse(JSON.stringify(savedState)), data[1], data[2], data[3]]);
     root.replaceWith(replacement);
    })
   ])]);
  });
  resetButton.disabled = true;
  function draftShadowConfig() {
   return { rules: JSON.parse(JSON.stringify(config.rules || [])), lists: JSON.parse(JSON.stringify(config.lists || [])) };
  }
  function scheduleShadowCheck(immediate) {
   clearTimeout(shadowTimer);
   var token = ++shadowToken;
   shadowTimer = setTimeout(function() {
    if (token !== shadowToken || !root.isConnected) return;
    if (!Array.isArray(config.rules) || config.rules.length < 2) {
     lastShadowing = [];
     renderShadowing([]);
     return;
    }
    var draft = draftShadowConfig();
    api.validate(draft, 'shadowing').then(function(result) {
     if (token !== shadowToken || !root.isConnected) return;
     if (!result || result.error) return;
     lastShadowing = Array.isArray(result.shadowing) ? result.shadowing : [];
     renderShadowing(lastShadowing);
    }).catch(function() {});
   }, immediate ? 0 : 350);
  }
  function changed() { editRevision++;draftState(true);dirty.textContent = 'Unsaved';scheduleShadowCheck(false);paintActionCompatibility();if(validationAttempted)paintRuleErrors(); }
  function confirmDelete(title, apply) {
   ui.showModal(title, [E('p', {}, ['Remove from the configuration?']), E('div', { 'class':'right' }, [
    E('button', { type:'button', 'class':'cbi-button cbi-button-neutral', click:function() { ui.hideModal(); } }, ['Cancel']),
    E('button', { type:'button', 'class':'cbi-button cbi-button-negative', click:function() { ui.hideModal(); apply(); } }, ['Delete'])
   ])]);
  }
  function notifyError(err) {
   if(Number.isInteger(err.ruleIndex)&&config.rules[err.ruleIndex]) {
    var rule=config.rules[err.ruleIndex];ruleView(rule).validation={field:err.field,message:err.message,signature:JSON.stringify(rule)};
    validationAttempted=true;revealRuleError(err.ruleIndex);return;
   }
   ui.addNotification(null, E('p', {}, [err.message || String(err)]), 'error');
  }
  function lockControls() {
   if (!busy) return;
   root.querySelectorAll('.cbi-dropdown').forEach(function(el) {
    if (!Object.prototype.hasOwnProperty.call(el,'_nadkopInert')) el._nadkopInert=el.inert;
    el.inert=true;
   });
   root.querySelectorAll('button,input,textarea,select').forEach(function(control) {
    if (!Object.prototype.hasOwnProperty.call(control,'_nadkopDisabled')) control._nadkopDisabled=control.disabled;
    control.disabled=true;
   });
  }
  function task(fn) {
   if (busy) return Promise.resolve();
   busy = true;
   lockControls();
   return Promise.resolve().then(fn).catch(notifyError).finally(function() {
    busy = false; root.querySelectorAll('button,input,textarea,select').forEach(function(b) {
     if (Object.prototype.hasOwnProperty.call(b, '_nadkopDisabled')) { b.disabled = b._nadkopDisabled; delete b._nadkopDisabled; }
    });root.querySelectorAll('.cbi-dropdown').forEach(function(el){
     if(Object.prototype.hasOwnProperty.call(el,'_nadkopInert')){el.inert=el._nadkopInert;delete el._nadkopInert;}
    });paintActionCompatibility();tuneControls();updateControls();
   });
  }
  function formatBytes(n) {
   var v = Number(n) || 0;
   if (v < 1024) return v + ' B';
   var units = ['KiB', 'MiB', 'GiB', 'TiB'];
   var i = -1;
   do { v /= 1024; i++; } while (v >= 1024 && i < units.length - 1);
   return (v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2)) + ' ' + units[i];
  }
  function renderCounters(counters) {
   var sig = JSON.stringify(counters || null);
   if (sig === countersRendered) return;
   countersRendered = sig;
   var keys = counters && typeof counters === 'object' ? Object.keys(counters) : [];
   if (!keys.length) {
    domReplace(countersBox, [E('p', { 'class': 'nk-counters-empty' }, ['No active nftables counters (service stopped or table not loaded).'])]);
    return;
   }
   var order = [
    ['tproxy_tcp', 'TProxy TCP'],
    ['tproxy_udp', 'TProxy UDP'],
    ['dns_intercept', 'DNS intercept (53)'],
    ['dot_return', 'DoT/DoQ return (853)'],
    ['dot_reject', 'DoT/DoQ reject (853)'],
    ['forward_guard', 'Forward kill-switch drops'],
    ['nfqws_queue', 'Zapret nfqws queue']
   ];
   var seen = {}, rows = [];
   order.forEach(function(item) {
    if (!Object.prototype.hasOwnProperty.call(counters, item[0])) return;
    seen[item[0]] = true;
    var c = counters[item[0]] || {};
    rows.push(E('li', { 'data-counter': item[0] }, [
     E('strong', {}, [item[1]]),
     E('span', {}, [(Number(c.packets) || 0).toLocaleString() + ' pkts · ' + formatBytes(c.bytes)])
    ]));
   });
   keys.sort().forEach(function(k) {
    if (seen[k]) return;
    var c = counters[k] || {};
    rows.push(E('li', { 'data-counter': k }, [
     E('strong', {}, [k]),
     E('span', {}, [(Number(c.packets) || 0).toLocaleString() + ' pkts · ' + formatBytes(c.bytes)])
    ]));
   });
   domReplace(countersBox, [E('ul', { 'class': 'nk-counter-list' }, rows)]);
  }
  var statusRendered = '';
  function status(s) {
   renderCounters(s.counters);
   var instances = s.instances || {}, x = instances.xray, nf = instances.nfqws, running = x && x.running;
   var zapret = nf && nf.running ? 'running' : s.zapretRequired === false ? 'not used' : 'not running';
   var statusText = 'Xray: ' + (running ? 'running' : 'stopped') + ' · Zapret: ' + zapret;
   if (statusBox.textContent !== statusText) statusBox.textContent = statusText;
   var checks = (s.runtimeChecks || []).map(function(check) {
    return { id: check.id || check.title, title: check.title, state: check.state, detail: check.detail };
   });
   // Rebuilding hidden diagnostics on every poll closes an open details and
   // replaces focused buttons. Leave the DOM alone while the payload is stable.
   var signature = JSON.stringify([s.enabled, s.generatedAt, running, nf && nf.running, s.zapretRequired,
    x && x.pid, nf && nf.pid, instances.monitor && instances.monitor.pid, checks]);
   if (signature === statusRendered) return;
   statusRendered = signature;
   var openChecks = {}, focusedCheck = '';
   Array.prototype.forEach.call(runtimeBox.querySelectorAll('details'), function(el) {
    if (el.open) openChecks[el.getAttribute('data-check-id')] = true;
    if (el.contains(document.activeElement)) focusedCheck = el.getAttribute('data-check-id');
   });
   var activeButton = serviceControls.contains(document.activeElement) ? document.activeElement.textContent : '';
   domReplace(runtimeBox, checks.map(function(check) {
    var line=[E('strong',{},[check.title==='Xray'?'Xray (VPN)':check.title]),E('span',{},[picker.icon({ok:'circle-check',success:'circle-check',warning:'circle-alert',error:'circle-x',info:'circle-alert',pending:'loader-circle',unknown:'circle-alert'}[check.state]||'circle-alert'),({ok:'Running',success:'Completed',warning:'Warning',error:'Error',info:'Not used',pending:'In progress',unknown:'No data'}[check.state]||check.state)])];
    return E('li',{'data-state':check.state},[['error','success','pending','unknown','warning'].indexOf(check.state)>=0||check.id==='runtime-dns-upstream'?E('details',{'data-check-id':check.id,open:openChecks[check.id]?'':null},[E('summary',{'class':'nk-runtime-line'},line),E('p',{},[check.detail])]):E('div',{'class':'nk-runtime-line'},line)]);
   }));
   if (focusedCheck) Array.prototype.some.call(runtimeBox.querySelectorAll('details'), function(el) {
    if (el.getAttribute('data-check-id') !== focusedCheck) return false;
    var summary = el.querySelector('summary');
    if (summary) summary.focus({preventScroll:true});
    return true;
   });
   domReplace(serviceInfo, [E('p', {}, ['Autostart: ' + (s.enabled ? 'enabled' : 'disabled')]),
    E('small', {}, ['Updated: ' + (s.generatedAt ? new Date(s.generatedAt * 1000).toLocaleString() : '—')])]);
   domReplace(serviceControls, [
    running ? button('Restart', function() { return act('restart'); }) : button('Start', function() { return act('start'); }),
    running ? button('Stop', function(ev) { confirmService('stop', ev.currentTarget); }) : '',
    button(s.enabled ? 'Disable autostart' : 'Enable autostart', function(ev) { return s.enabled ? confirmService('disable', ev.currentTarget) : act('enable'); })
   ].filter(Boolean));
   serviceControls.querySelectorAll('button').forEach(function(b) {
    if (b.textContent === 'Stop') b.setAttribute('data-service-action', 'stop');
    if (b.textContent === 'Disable autostart') b.setAttribute('data-service-action', 'disable');
   });
   if (activeButton) Array.prototype.some.call(serviceControls.querySelectorAll('button'), function(b) {
    if (b.textContent !== activeButton || b.disabled) return false;
    b.focus({preventScroll:true});
    return true;
   });
  }
  function refresh() { return checked(api.status()).then(status); }
  function act(action) { return task(function() { return checked(api.service(action)).then(refresh); }); }
  function confirmService(action, control) {
   if (busy) return;
   var stop = action === 'stop';
   ui.showModal(stop ? 'Stop the service?' : 'Disable autostart?', [
    E('p', {}, [stop ? 'Stopping the service will interrupt transparent LAN traffic interception.' : 'The service will not start automatically. The currently running service will continue.']),
    E('div', { 'class':'right' }, [
     button('Cancel', function() {
      ui.hideModal();
      restoreActionFocus(control, serviceControls, 'button[data-service-action="' + action + '"]', 'button');
     }),
     E('button', { type:'button', 'class':'cbi-button cbi-button-negative', click:function() {
      if (busy) return;
      ui.hideModal();
      return act(action);
     } }, [stop ? 'Stop' : 'Disable'])
    ])
   ]);
  }
  function domReplace(el, children) { while (el.firstChild) el.removeChild(el.firstChild); children.forEach(function(c) { el.appendChild(c); }); lockControls(); }
  // Tuning has its own short RPC operations. A background run must leave the
  // cancel/status controls available, and must never silently edit the draft.
  var tuneJob=null,tunePending=false,tuneRefreshing=false,tuneKnown=false,tuneSites='',tuneProtocols=['https'],tuneRendered='';
  var tuneState=E('p',{role:'status','aria-live':'polite'}),tuneResults=E('div'),tuneProgress=E('progress',{'aria-label':'Network probes completed',value:0,max:1,hidden:''});
  var tuneSitesEditor=area('',function(v){tuneSites=v;},4);
  tuneSitesEditor.setAttribute('placeholder','example.org\nexample.net');
  var tuneProtocolEditor=select('https',[['https','HTTPS · TLS, TCP 443'],['both','HTTP and HTTPS · TCP 80/443']],function(v){tuneProtocols=v==='both'?['http','https']:['https'];});
  function tuneActive() {return tuneJob&&['queued','running','restoring'].indexOf(tuneJob.status)>=0;}
  function tuneCall(action,job,strategy){return checked(api.zaprettune(action,config.wanInterface||'',tuneSites.split(/[\s,]+/).filter(Boolean),tuneProtocols,revision,job||'',strategy||''));}
  function tuneResponse(result,allowEmpty){
   if(!result||!Object.prototype.hasOwnProperty.call(result,'job')||(!allowEmpty&&result.job===null))throw new Error('No confirmed task state');
   var j=result.job;
   if(j!==null&&(!j||!/^[0-9a-f]{32}$/.test(j.id||'')||['queued','running','restoring','completed','unneeded','no_strategy','inconclusive','failed','cancelled','recovery_failed'].indexOf(j.status)<0||typeof j.message!=='string'||typeof j.restored!=='boolean'||!Array.isArray(j.results)||!Array.isArray(j.strategies)||!Number.isFinite(j.completed)||!Number.isFinite(j.total)))throw new Error('Corrupted task state response');
   return j;
  }
  // Writing an unchanged boolean still emits DOM mutations; a 2 s poll doing
  // that to visible controls shows up as flicker in some browsers.
  function tuneSet(el,key,value){if(el[key]!==value)el[key]=value;}
  function tuneControls(){
   tuneSet(tuneStart,'disabled',busy||tunePending||!tuneKnown||!!tuneActive()||!!(tuneJob&&!tuneJob.restored));
   tuneSet(tuneCancel,'disabled',tunePending||(tuneKnown&&(!tuneJob||(!tuneActive()&&tuneJob.restored))));
   tuneSet(tuneRefresh,'disabled',tunePending);
   tuneSet(tuneChoose,'disabled',busy||tunePending||!tuneKnown||!tuneJob||tuneJob.status!=='completed'||!tuneJob.restored||!tuneJob.winner);
   tuneSet(tuneChoose,'hidden',!(tuneJob&&tuneJob.status==='completed'&&tuneJob.restored&&tuneJob.winner));
   tuneSet(tuneSitesEditor,'disabled',tunePending||!!tuneActive());
   tuneSet(tuneProtocolEditor,'disabled',tuneSitesEditor.disabled);
  }
  function showTune(job){
   tuneJob=job||null;tuneKnown=true;
   tuneState.textContent=job?job.message+(job.restored?' Temporary resources have been removed.':job.status==='restoring'?' Cleanup is not confirmed yet.':''):'Tuning has not been started yet.';
   tuneProgress.hidden=!job||!tuneActive();
   if(job){tuneProgress.max=Math.max(1,job.total||1);tuneProgress.value=job.completed||0;tuneProgress.setAttribute('aria-valuetext','Completed '+(job.completed||0)+' probes out of '+(job.total||0));}
   var signature=JSON.stringify(job?[job.id,job.status,job.completed,job.winner]:null);
   if(signature===tuneRendered){tuneControls();return;}
   tuneRendered=signature;
   var previousDetails=tuneResults.querySelector('details'),detailsOpen=previousDetails&&previousDetails.open;
   var focusedSummary=previousDetails&&document.activeElement===previousDetails.querySelector('summary');
   var previousList=tuneResults.querySelector('ul'),listScroll=previousList?previousList.scrollTop:0;
   var content=[];
   if(job){
    content.push(E('p',{},['Check '+new Date(job.startedAt*1000).toLocaleString()+' · WAN: '+job.wan+' · probes: '+(job.completed||0)]));
    if(job.results&&job.results.length){
     var titles={};(job.strategies||[]).forEach(function(s){titles[s.id]=s.title;});
     content.push(E('details',{},[E('summary',{},['Per-site and per-protocol results ('+job.results.length+')']),E('ul',{'class':'nk-tune-results'},job.results.map(function(r){
      var stage=r.stage==='baseline'?'No strategy':r.stage==='baseline_recheck'?'No-strategy recheck':(titles[r.strategy]||r.strategy)+' · attempt '+r.round;
      var reason={timeout:'timed out',connection_or_tls:'connection or TLS error',tls_certificate:'TLS certificate error',http_status_or_body:'HTTP or response read error',queue_not_used:'nfqws processing not confirmed'}[r.code]||r.code;
      return E('li',{},[E('strong',{},[r.host+' · '+r.protocol.toUpperCase()]),E('span',{},[stage]),E('span',{},[(r.ok?'Available':'Failed: '+reason)+(r.httpStatus?' · HTTP '+r.httpStatus:'')+' · '+r.delayMs+' ms'+(r.queued?' · nfqws confirmed':' · nfqws not confirmed')])]);
     }))]));
    }
    if(job.winner){var winner=(job.strategies||[]).find(function(s){return s.id===job.winner;});if(winner)content.push(E('pre',{'class':'nk-tune-args'},[winner.args.join('\n')]));}
   }
   domReplace(tuneResults,content);
   var nextDetails=tuneResults.querySelector('details');if(nextDetails){nextDetails.open=!!detailsOpen;if(focusedSummary)nextDetails.querySelector('summary').focus({preventScroll:true});}
   var nextList=tuneResults.querySelector('ul');if(nextList)nextList.scrollTop=listScroll;
   tuneControls();
  }
  function tuneOperation(fn){
   if(tunePending)return Promise.resolve();tunePending=true;tuneControls();
   return Promise.resolve().then(fn).catch(function(err){tuneKnown=false;tuneState.textContent='No tuner response: '+err.message+'. The task may still be running. Refresh the state or send a cancellation.';notifyError(err);})
    .finally(function(){tunePending=false;tuneControls();});
  }
  function refreshTune(){
   // Background status polling must not disable the draft fields: disabling a
   // focused textarea blurs it, so a 2 s poll made typing impossible.
   if(tunePending||tuneRefreshing)return Promise.resolve();
   tuneRefreshing=true;tuneControls();
   return tuneCall('status').then(function(result){
    if(!tunePending)showTune(tuneResponse(result,true));
   }).catch(function(err){
    tuneKnown=false;tuneState.textContent='No tuner response: '+err.message+'. The task may still be running. Refresh the state or send a cancellation.';
   }).finally(function(){tuneRefreshing=false;tuneControls();});
  }
  var tuneStart=button('Start tuning',function(){
   if(busy)return;return tuneOperation(function(){return tuneCall('start').then(function(result){showTune(tuneResponse(result,false));});});
  },true);
  var tuneCancel=button('Cancel tuning',function(){return tuneOperation(function(){var id=tuneKnown&&tuneJob?tuneJob.id:'';return tuneCall('cancel',id).then(function(result){if(result.ok!==true)throw new Error('Cancellation not confirmed');tuneState.textContent='Cancellation requested. Waiting for confirmation that temporary resources were removed.';return tuneCall('status',id).then(function(result){showTune(tuneResponse(result,true));});});});});
  var tuneRefresh=button('Refresh tuner state',refreshTune);
  var tuneChoose=button('Apply the verified strategy to settings',function(){
   if(busy||tunePending||!tuneJob)return;
   var selected=tuneJob;
   ui.showModal('Replace the manual strategy in the draft?',[
    E('p',{},['Only the selected sites were checked over IPv4, HTTP/HTTPS via WAN '+selected.wan+'. Manual arguments will be replaced in the current draft. To start the service, then click "Save and apply".']),
    E('div',{'class':'right'},[button('Cancel',function(){ui.hideModal();}),button('Replace in draft',function(){
     ui.hideModal();var selectionRevision=editRevision;return tuneOperation(function(){return tuneCall('select',selected.id,selected.winner).then(function(result){
      if(!Array.isArray(result.args)||!result.args.length||result.wan!==config.wanInterface)throw new Error('The result does not match the current WAN');
      if(editRevision!==selectionRevision)throw new Error('The draft changed during selection; repeat the strategy transfer');
      config.zapretArgs=result.args.slice();zapretEditor.value=config.zapretArgs.join('\n');changed();
      tuneState.textContent='The verified strategy has been moved to the draft. To apply it, click "Save and apply".';
     });});
    },true)])]);
  });
  var tuneBox=E('div',{'class':'nk-tuner'},[
   E('h4',{},['Automatic strategy tuning']),
   E('p',{},['Up to 6 minutes. Probes run from the router via the selected WAN. Working rules and manual arguments are preserved. You can close the page; the task will continue and remove temporary resources.']),
   settingField('Tuning sites',tuneSitesEditor,'1 to 4 public domains, one per line. No URLs, IPs, paths, or parameters.'),
   settingField('Tuning protocols',tuneProtocolEditor,'IPv4 and TCP only. An HTTP 200–399 response is expected; for HTTPS the TLS certificate is verified too. QUIC/HTTP3, IPv6, and LAN access are not verified by this check.'),
   E('div',{'class':'nk-toolbar'},[tuneStart,tuneCancel,tuneRefresh,tuneChoose]),tuneState,tuneProgress,tuneResults
  ]);
  var zapretEditor=area(config.zapretArgs.join('\n'),function(v){config.zapretArgs=v.split('\n').map(function(a){return a.trim();}).filter(Boolean);changed();paintActionCompatibility();},7);
  var zapretUDPEditor=area(config.zapretUdpArgs.join('\n'),function(v){var args=v.split('\n').map(function(a){return a.trim();}).filter(Boolean);if(args.length)config.zapretUdpArgs=args;else delete config.zapretUdpArgs;changed();},3);
  zapretUDPEditor.setAttribute('placeholder','--dpi-desync=fake\n--dpi-desync-repeats=6');
  tuneControls();
  var updateState=null,updatePending=false,updateRefreshing=false,updateRendered='';
  var updateStatusLine=E('p',{role:'status','aria-live':'polite'},['Version information has not been loaded yet.']);
  var updateMetaLine=E('small',{});
  function updateActive(){return updateState&&['checking','downloading','installing'].indexOf(updateState.state)>=0;}
  function updateCall(action){return checked(api.update(action));}
  function updateVersionLabel(v){
   if(!v)return '—';
   var parts=[];
   if(v.ui)parts.push('UI '+v.ui);
   if(v.core)parts.push('core '+v.core);
   if(v.nfqws)parts.push('nfqws '+v.nfqws);
   return parts.length?parts.join(', '):'—';
  }
  function updateControls(){
   var active=!!updateActive();
   tuneSet(updateCheckBtn,'disabled',busy||updatePending||active);
   tuneSet(updateApplyBtn,'disabled',busy||updatePending||active||!(updateState&&updateState.available&&!updateState.downgrade));
   tuneSet(updateApplyBtn,'hidden',!(updateState&&updateState.available&&!updateState.downgrade));
  }
  function showUpdate(s){
   if(!s||typeof s!=='object')return;
   updateState=s;
   var signature=JSON.stringify([s.state,s.message,s.available,s.downgrade,s.uiUpdated,s.lastCheckAt,s.installed,s.latest&&s.latest.tag,s.upgradable]);
   if(signature===updateRendered){updateControls();return;}
   updateRendered=signature;
   var text=s.message||'';
   if(!text){
    if(s.state==='idle')text='Updates have not been checked yet.';
    else if(s.state==='available'&&s.latest)text='Update '+s.latest.tag+' is available.';
    else if(s.state==='up_to_date')text='Nadkop is up to date.';
    else if(s.state==='completed')text=s.uiUpdated?'Updated. Reload the LuCI page to load the new interface.':'Update completed.';
    else if(s.state==='failed')text=s.error||'Update failed.';
   }
   updateStatusLine.textContent=text;
   var meta=[];
   var inst=updateVersionLabel(s.installed);
   if(inst!=='—')meta.push('Installed: '+inst);
   if(s.latest&&s.latest.tag)meta.push('Latest: '+s.latest.tag);
   if(s.lastCheckAt)meta.push('Checked: '+new Date(s.lastCheckAt*1000).toLocaleString());
   updateMetaLine.textContent=meta.join(' · ');
   updateControls();
  }
  function updateOperation(fn){
   if(updatePending)return Promise.resolve();
   updatePending=true;updateControls();
   return Promise.resolve().then(fn).catch(function(err){
    updateStatusLine.textContent='Update check error: '+(err.message||String(err));
    notifyError(err);
   }).finally(function(){updatePending=false;updateControls();});
  }
  function refreshUpdate(){
   if(updatePending||updateRefreshing)return Promise.resolve();
   updateRefreshing=true;
   return updateCall('status').then(function(result){
    if(!updatePending)showUpdate(result);
   }).catch(function(){}).finally(function(){updateRefreshing=false;updateControls();});
  }
  var updateCheckBtn=button('Check for updates',function(){
   return updateOperation(function(){return updateCall('check').then(showUpdate);});
  });
  var updateApplyBtn=button('Update now',function(){
   if(busy||updatePending||!updateState||!updateState.available)return;
   var tag=updateState.latest&&updateState.latest.tag?updateState.latest.tag:'latest';
   ui.showModal('Install Nadkop '+tag+'?',[
    E('p',{},['Packages will be downloaded over HTTPS, verified against SHA256 checksums, and installed. Your configuration, subscriptions, and rules are preserved. Running services restart briefly.']),
    E('div',{'class':'right'},[button('Cancel',function(){ui.hideModal();}),button('Install update',function(){
     ui.hideModal();
     return updateOperation(function(){return updateCall('apply').then(showUpdate);});
    },true)])
   ]);
  },true);
  var updateBox=E('div',{'class':'nk-updates'},[
   updateStatusLine,updateMetaLine,
   E('div',{'class':'nk-toolbar'},[updateCheckBtn,updateApplyBtn])
  ]);
  updateControls();
  function restoreActionFocus(previous, scope, selector, fallback) {
   if (!previous || (document.activeElement !== document.body && document.activeElement !== previous)) return;
   var control = scope && scope.querySelector(selector);
   if (control && (control.disabled || control.closest('[hidden]'))) control = null;
   if (!control) control = scope && scope.querySelector(fallback);
   if (control) control.focus({preventScroll:true});
  }
  function save(apply) {
   if(busy)return Promise.resolve();
   validationAttempted=true;paintRuleErrors();
   var invalid=config.rules.findIndex(function(rule){return !!ruleIssue(rule);});
   if(invalid>=0){revealRuleError(invalid);return Promise.resolve();}
   return task(function() {
    var savedEditRevision = editRevision, clean = JSON.parse(JSON.stringify(config));
    clean.sources.forEach(function(s, i) {
     s.headers = JSON.parse(config.sources[i]._headers || '{}'); delete s._headers;
     if (s.file) { delete s.url; delete s.headers; delete s.hwid; delete s.format; } else { delete s.file; }
    });
    var nodes = JSON.parse(nodesText);
    if (!Array.isArray(nodes)) throw new Error('Local nodes must be a JSON array');
    var phase = 'validate';
    return checked(api.validate(clean)).then(function(validation) {
     lastShadowing = Array.isArray(validation && validation.shadowing) ? validation.shadowing : [];
     renderShadowing(lastShadowing);
     phase = 'save';
     return checked(api.save(clean,nodes,revision)).then(function(result) {
      if (!result || typeof result.revision !== 'string' || !result.revision) throw new Error('Save not confirmed: missing configuration revision.');
      return result;
     });
    }).then(function(result) {
     phase = 'saved';
     revision = result.revision;
     savedState = JSON.parse(JSON.stringify({config:clean,nodes:nodes,revision:revision,servers:result.servers || nodeTags}));
     rememberRuleViews(); if(editRevision===savedEditRevision){draftState(false);dirty.textContent = 'Saved';}
     if (result.servers) { nodeTags = result.servers; rules(); renderPoolFilters(); renderPool(); }
     if (apply) {
      phase = 'service';
      return checked(api.service('restart')).then(function() {
       phase = 'applied';
       if(editRevision===savedEditRevision)dirty.textContent = 'Saved and applied';
       return refresh();
      });
     }
    }).catch(function(err) {
     var newer = editRevision!==savedEditRevision;
     if (phase === 'save') dirty.textContent = 'Save not confirmed' + (newer ? ' · there are new changes' : '');
     else if (phase === 'service') dirty.textContent = (newer ? 'Unsaved · ' : 'Saved, ') + 'apply not confirmed';
     throw err;
    });
   });
  }
  function sourceHost(value) { try { return new URL(value).hostname; } catch (_) { return 'Subscription'; } }
  var sourceInput, sourceMessage = E('p', { 'class': 'nk-source-message', role: 'status', 'aria-live': 'polite' });
  var sourceHeaders = '{}', sourceHWID = true;
  function insertSource(location) {
   location = location.trim();
   if (!location) return Promise.resolve();
   var options = { headers: JSON.parse(sourceHeaders), hwid: { enabled: sourceHWID } };
   sourceMessage.textContent = 'Loading subscription…'; sourceMessage.classList.remove('is-error');
   return checked(api.addsource(location, revision, options)).then(function(result) {
    revision = result.revision;
    var source = result.source;
    if (!config.sources.some(function(s) { return s.name === source.name; })) {
     source._headers = JSON.stringify(source.headers || {}, null, 2); config.sources.push(source);
    }
    nodeTags = result.servers || nodeTags;
    savedState.revision = revision; savedState.servers = JSON.parse(JSON.stringify(nodeTags));
    if (!savedState.config.sources.some(function(s) { return s.name === source.name; }))
     savedState.config.sources.push(JSON.parse(JSON.stringify(source)));
    sourceInput.value = '';
    sourceMessage.textContent = result.existing ? 'Already added: ' + source.name : 'Added: ' + source.name;
    sources(); rules(); renderPoolFilters(); renderPool();
   }).catch(function(err) {
    sourceMessage.textContent = err.message || String(err); sourceMessage.classList.add('is-error'); throw err;
   });
  }
  function submitSource() {
   if (busy || !sourceInput.value.trim()) return;
   return task(function() { return insertSource(sourceInput.value); });
  }
  sourceInput = E('input', { type: 'text', 'class': 'cbi-input-text nk-source-input',
   'aria-label': 'Subscription link or JSON path', placeholder: 'https://… or /etc/nadkop/provider.json',
   autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false',
   paste: function() { window.setTimeout(submitSource, 0); },
   change: submitSource, blur: submitSource,
   keydown: function(ev) { if (ev.key === 'Enter') { ev.preventDefault(); submitSource(); } }
  });
  function shadowingList(items, allowActions) {
   if (!Array.isArray(items) || !items.length) return null;
   var hasWarning = items.some(function(f) { return f && f.severity === 'warning'; });
   return E('div', { 'class': 'nk-shadowing', 'data-severity': hasWarning ? 'warning' : 'info' }, [
    E('strong', {}, [hasWarning ? 'Rule shadowing warnings' : 'Redundant rules']),
    E('ul', {}, items.map(function(f) {
     var sev = f && f.severity === 'warning' ? 'warning' : 'info';
     var children = [E('span', { 'class': 'nk-shadowing-text' }, [f && f.message || ''])];
     if (allowActions && sev === 'warning' && f && f.safeToMove && Number.isInteger(f.ruleIndex) && Number.isInteger(f.shadowedBy) && f.ruleIndex > f.shadowedBy && config.rules[f.ruleIndex] && config.rules[f.shadowedBy]) {
      var targetNum = f.shadowedBy + 1;
      children.push(E('button', {
       type: 'button',
       'class': 'cbi-button cbi-button-action nk-action nk-shadowing-fix',
       click: function() {
        if (busy) return;
        moveRule(f.ruleIndex, f.shadowedBy);
        scheduleShadowCheck(true);
       }
      }, ['Move above Rule ' + targetNum]));
     }
     return E('li', { 'data-severity': sev, 'class': 'nk-shadowing-item' }, children);
    }))
   ]);
  }
  function renderShadowing(items) {
   var section = shadowingList(items, true);
   if (!section) {
    shadowingBox.hidden = true;
    shadowingBox.removeAttribute('data-severity');
    domReplace(shadowingBox, []);
    return;
   }
   shadowingBox.setAttribute('data-severity', section.getAttribute('data-severity'));
   domReplace(shadowingBox, Array.prototype.slice.call(section.childNodes));
   shadowingBox.hidden = false;
  }
  function renderDiagnostics(result) {
   var labels = { ok: 'Done', error: 'Error', warning: 'Warning', skipped: 'Skipped', pending: 'Pending' };
   var shadowSection = shadowingList(result.shadowing, false);
   var children = [E('p', { role: 'status' }, [result.ok ? 'Check passed' + ((result.steps || []).some(function(s) { return s.state === 'warning'; }) ? ' with warnings' : '') : 'Check failed']),
    E('ol', { 'class': 'nk-diagnostic-steps' }, (result.steps || []).map(function(step) {
     var row = E('details', { 'data-step': step.id, 'data-state': step.state }, [
      E('summary', {}, [(step.title==='Xray'?'Xray (VPN)':step.title) + ' · ' + (labels[step.state] || step.state)]),
      E('p', {}, [step.detail || '—']), E('small', {}, [String(step.durationMs || 0) + ' ms'])
     ]);
     row.open = step.state === 'error' || step.state === 'warning';
     return E('li', {}, [row]);
    }))];
   if (shadowSection) children.push(shadowSection);
   domReplace(diagnosticBox, children);
  }
  function diagnose() {
   return task(function() {
    domReplace(diagnosticBox, [E('p', { role: 'status' }, ['Checking…'])]);
    return api.check().then(function(result) {
     if (!Array.isArray(result.steps)) throw new Error(result.error || 'Could not get check results');
     renderDiagnostics(result);
    }).catch(function(err) {
     domReplace(diagnosticBox, [E('p', { role: 'alert' }, [err.message || String(err)])]);
     throw err;
    });
   });
  }
  var tracePending = false;
  var traceTargetInput = E('input', { 'class': 'cbi-input-text nk-trace-target', type: 'text', placeholder: 'example.com, https://example.com/path, or 1.2.3.4', 'aria-label': 'Route test target' });
  var traceNetSelect = E('select', { 'class': 'cbi-input-select nk-trace-net', 'aria-label': 'Route test network' }, [
   E('option', { value: 'tcp', selected: '' }, ['TCP']),
   E('option', { value: 'udp' }, ['UDP'])
  ]);
  var tracePortInput = E('input', { 'class': 'cbi-input-text nk-trace-port', type: 'number', min: '1', max: '65535', placeholder: 'auto (443 for domain)', title: 'Defaults to 443 for domains (80 for http:// URLs); leave blank or enter a port for raw IPs.', 'aria-label': 'Route test port' });
  var traceProtoSelect = E('select', { 'class': 'cbi-input-select nk-trace-proto', 'aria-label': 'Route test protocol hint' }, [
   E('option', { value: '', selected: '' }, ['Protocol: auto']),
   E('option', { value: 'tls' }, ['TLS']),
   E('option', { value: 'http' }, ['HTTP']),
   E('option', { value: 'quic' }, ['QUIC']),
   E('option', { value: 'discord' }, ['Discord']),
   E('option', { value: 'stun' }, ['STUN']),
   E('option', { value: 'wireguard' }, ['WireGuard']),
   E('option', { value: 'dht' }, ['DHT']),
   E('option', { value: 'unknown' }, ['Unknown'])
  ]);
  var traceResultBox = E('div', { 'class': 'nk-trace-result', 'aria-live': 'polite' });
  var traceButton = button('Test', function() { return runTrace(); }, true);
  function renderTraceResult(res, source) {
   var actionLabels = { proxy: 'VPN (proxy)', direct: 'Direct', zapret: 'Zapret', block: 'Block' };
   var ruleLabel;
   if (res.ruleIndex >= 0) {
    ruleLabel = 'Rule ' + (res.ruleIndex + 1) + (res.ruleName ? ': ' + res.ruleName : '');
   } else if (res.matched && res.reason && res.reason.indexOf('blockEncryptedDNS') === 0) {
    ruleLabel = 'Encrypted DNS block';
   } else if (res.matched && res.reason && res.reason.indexOf('killSwitch') === 0) {
    ruleLabel = 'Kill-switch FakeDNS block';
   } else if (res.matched && res.reason && res.reason.indexOf('zapret L7 fallback') === 0) {
    ruleLabel = 'Zapret L7 fallback';
   } else {
    ruleLabel = 'Default policy';
   }
   var badges = [
    E('span', { 'class': 'nk-trace-badge', 'data-action': res.action }, [actionLabels[res.action] || res.action])
   ];
   if (res.hoisted) badges.push(E('span', { 'class': 'nk-trace-badge is-hoisted' }, ['Hoisted above IP rule']));
   if (source === 'draft') badges.push(E('span', { 'class': 'nk-trace-badge is-draft' }, ['Unsaved draft']));
   var rows = [
    E('div', { 'class': 'nk-trace-head' }, [
     E('strong', {}, [res.target + (res.port ? ':' + res.port : '') + '/' + res.network + (res.protocol ? ' (' + res.protocol + ')' : '')]),
     E('div', { 'class': 'nk-trace-badges' }, badges)
    ]),
    E('dl', { 'class': 'nk-trace-meta' }, [
     E('dt', {}, ['Matched rule']), E('dd', {}, [ruleLabel]),
     E('dt', {}, ['Outbound']), E('dd', {}, [res.resolvedTarget || res.outboundTag || res.action]),
     E('dt', {}, ['Reason']), E('dd', {}, [res.reason || '—']),
     E('dt', {}, ['Compiled Xray']), E('dd', {}, [(res.xrayRuleIndex >= 0 ? 'rule #' + (res.xrayRuleIndex + 1) : 'default') + ' → ' + (res.outboundTag || res.action) + ' (' + (res.routingMode || 'AsIs') + ')'])
    ])
   ];
   if (res.nfqwsProfile) {
    var prof = res.nfqwsProfile;
    var profState = prof.matched && !prof.warning ? 'ok' : 'warning';
    rows.push(E('div', { 'class': 'nk-trace-nfqws', 'data-state': profState }, [
     E('strong', {}, ['nfqws: ']),
     E('span', {}, [prof.warning || prof.summary || '—'])
    ]));
   }
   if (Array.isArray(res.notes) && res.notes.length > 0) {
    rows.push(E('ul', { 'class': 'nk-trace-notes' }, res.notes.map(function(note) {
     return E('li', {}, [note]);
    })));
   }
   domReplace(traceResultBox, rows);
  }
  function buildCleanDraftConfig() {
   var clean = JSON.parse(JSON.stringify(config));
   clean.sources.forEach(function(s, i) {
    s.headers = JSON.parse(config.sources[i]._headers || '{}'); delete s._headers;
    if (s.file) { delete s.url; delete s.headers; delete s.hwid; delete s.format; } else { delete s.file; }
   });
   return clean;
  }
  function runTrace() {
   if (tracePending || busy) return Promise.resolve();
   var target = (traceTargetInput.value || '').trim();
   if (!target) {
    domReplace(traceResultBox, [E('p', { role: 'alert', 'class': 'nk-trace-error' }, ['Enter a domain, URL, or IP address to test.'])]);
    traceTargetInput.focus();
    return Promise.resolve();
   }
   var port = 0;
   var portRaw = (tracePortInput.value || '').trim();
   if (portRaw !== '') {
    port = Number(portRaw);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
     domReplace(traceResultBox, [E('p', { role: 'alert', 'class': 'nk-trace-error' }, ['Port must be an integer between 1 and 65535.'])]);
     tracePortInput.focus();
     return Promise.resolve();
    }
   }
   var draft = null;
   if (draftDirty) {
    try { draft = buildCleanDraftConfig(); }
    catch (err) {
     domReplace(traceResultBox, [E('p', { role: 'alert', 'class': 'nk-trace-error' }, ['Cannot read unsaved draft: ' + (err.message || String(err))])]);
     return Promise.resolve();
    }
   }
   tracePending = true;
   traceButton.disabled = true;
   domReplace(traceResultBox, [E('p', { role: 'status' }, ['Testing route…'])]);
   return checked(api.trace(target, traceNetSelect.value || 'tcp', port, traceProtoSelect.value || '', draft || undefined)).then(function(resp) {
    if (!resp || !resp.result) throw new Error('Could not get trace result');
    renderTraceResult(resp.result, resp.source || (draft ? 'draft' : 'saved'));
   }).catch(function(err) {
    domReplace(traceResultBox, [E('p', { role: 'alert', 'class': 'nk-trace-error' }, [err.message || String(err)])]);
   }).finally(function() {
    tracePending = false;
    if (!busy) traceButton.disabled = false;
   });
  }
  [traceTargetInput, tracePortInput].forEach(function(el) {
   el.addEventListener('keydown', function(ev) { if (ev.key === 'Enter') { ev.preventDefault(); runTrace(); } });
  });
  var traceSection = E('div', { 'class': 'nk-trace' }, [
   E('p', { 'class': 'cbi-value-description' }, ['Simulate how compiled Xray rules and Zapret nfqws profiles handle a domain, URL, or IP without making network requests.']),
   E('div', { 'class': 'nk-trace-controls' }, [traceTargetInput, traceNetSelect, tracePortInput, traceProtoSelect, traceButton]),
   traceResultBox
  ]);
  function sourceTitle(name) {
   var source = config.sources.find(function(s) { return s.name === name; });
   return source && source.title || name;
  }
  function renameSource(source) {
   if(busy)return;
   var editor = input(source.title || source.name,function() {});
   editor.setAttribute('maxlength','80'); editor.setAttribute('aria-label','Subscription name');
   function commit() {
    if(busy)return;
    var title = editor.value.trim();
    if (!title || title.length>80) { editor.focus(); return; }
    source.title = title; changed(); ui.hideModal(); sources(); rules(); renderPoolFilters(); renderPool();
   }
   editor.addEventListener('keydown',function(ev) { if(ev.key==='Enter') {ev.preventDefault();commit();} });
   ui.showModal('Subscription name',[editor,E('div',{'class':'right'},[
    button('Cancel',function(){ui.hideModal();}),button('Save',commit,true)
   ])]); editor.focus(); editor.select();
  }
  function sources() {
   var expanded = Array.from(sourceBox.querySelectorAll('details')).map(function(d) { return d.open; });
   domReplace(sourceBox, config.sources.map(function(s, i) {
    var hwid = s.hwid || { enabled: true };
    function deviceValue(key, value) { if (!s.hwid) s.hwid = { enabled: true }; s.hwid[key] = value; changed(); }
    function deviceInput(key, fallback) {
     var control = input(hwid[key], function(v) { deviceValue(key, v); });
     control.setAttribute('placeholder', fallback || 'Automatically');
     return control;
    }
    return E('section', { 'class': 'cbi-section nk-source-section' }, [
     E('details', {}, [E('summary', { 'class':'nk-source-heading' }, [E('strong', {}, [sourceTitle(s.name)]),
      E('small', {}, [(s.file ? s.file : sourceHost(s.url)) + ' · ' + nodeTags.filter(function(n) { return n.source === s.name && n.available && !n.separator; }).length]),
      E('button',{type:'button','class':'cbi-button cbi-button-neutral nk-action nk-source-rename','aria-label':'Rename subscription ' + sourceTitle(s.name),click:function(ev){ev.preventDefault();ev.stopPropagation();renameSource(s);}},[picker.icon('pencil')])]),
     s.file ? field('JSON file', input(s.file, function(v) { s.file = v; changed(); }), 'Absolute path on the router, starting with /.') :
      field('Subscription URL', input(s.url, function(v) { s.url = v; changed(); }, 'password')),
     s.file ? E('span') : field('HTTP headers', area(s._headers, function(v) { s._headers = v; changed(); }, 3), 'Example: {"Authorization":"Bearer …","User-Agent":"…"}'),
     s.file ? E('span') : field('Subscription format', select(s.format || 'xray-json', [['xray-json', 'Xray JSON'], ['links', 'Links / base64']], function(v) {
      s.format = v; changed();
     }), 'Xray JSON preserves connection parameters. Choose links if the provider does not serve JSON.'),
     s.file ? E('span') : field('Send HWID', select(hwid.enabled ? 'on' : 'off', [['off', 'Disabled'], ['on', 'Enabled']], function(v) {
      if (!s.hwid) s.hwid = {};
      s.hwid.enabled = v === 'on'; changed(); sources();
     }), 'Device identifier at the provider. A custom X-HWID header takes priority.'),
     !s.file && hwid.enabled ? E('div', {}, [
      field('Router HWID', identity.id ? E('code', { 'class': 'nk-identity' }, [identity.id]) : E('span', {}, [identity.error || 'HWID unavailable']),
       'Persistent router identifier. It survives upgrades and backups.'),
      field('Custom HWID', deviceInput('id', identity.id), 'Leave empty for the router HWID. 10–64 Latin letters, digits, and = or - characters are allowed.'),
      field('Device OS', deviceInput('os', identity.os)),
      field('OS version', deviceInput('version', identity.version)),
      field('Device model', deviceInput('model', identity.model))
     ]) : E('span'),
     button('Delete subscription', function() { confirmDelete('Delete subscription "' + s.name + '"?',function() { config.sources.splice(i,1); changed(); sources(); }); })
     ])
    ]);
   }));
   sourceBox.querySelectorAll('details').forEach(function(d, i) { d.open = !!expanded[i]; });
  }
  function ruleRefs(rule) { return rule.nodeRefs || (rule.nodeRef ? [rule.nodeRef] : []); }
  function serverByRef(ref) { return nodeTags.find(function(s) { return s.id === ref; }) || { id:ref, name:'Server unavailable', protocol:'', source:'', available:false }; }
  function serversForRule(rule) {
   if (ruleRefs(rule).length) return ruleRefs(rule).map(serverByRef);
   if (rule.node) {
    var matches = nodeTags.filter(function(s) { return !s.separator && (s.tag === rule.node || (s.aliases || []).indexOf(rule.node) >= 0); });
    return matches.length === 1 ? matches : [{ id:'', name:rule.node, protocol:'', source:rule.node.split('/')[0], available:false }];
   }
   return [];
  }
  function setRuleRefs(rule, refs) {
   delete rule.node; delete rule.nodeRef; delete rule.nodeRefs;
   if (refs.length > 1) { rule.nodeRefs = refs; rule.selection = rule.selection || { mode:'priority' }; }
   else { if (refs.length) rule.nodeRef = refs[0]; }
   rule.action = 'proxy';
  }
  function removeServer(index, memberIndex) {
   if(busy)return;
   var rule = config.rules[index], refs = serversForRule(rule).map(function(s) { return s.id; });
   refs.splice(memberIndex,1); setRuleRefs(rule,refs); changed(); rules(); renderPool(); if(refs.length)checkRule(rule);
  }
  function moveServer(index, from, to, control) {
   if(busy)return;
   control = document.activeElement === control ? control : null;
   var rule = config.rules[index], refs = ruleRefs(rule).slice();
   if (to<0 || to>=refs.length) return;
   var ref = refs.splice(from,1)[0]; refs.splice(to,0,ref); setRuleRefs(rule,refs); changed(); rules(); renderPool();
   var section = ruleBox.querySelector('[data-rule-index="' + index + '"]');
   var card = section && Array.from(section.querySelectorAll('.nk-server-card')).find(function(el) { return el.getAttribute('data-server-id') === ref; });
   restoreActionFocus(control, card, '[data-move-server="' + (to < from ? 'up' : 'down') + '"]:not(:disabled)', '.nk-move-server:not(:disabled)');
  }
  function reorderServer(index, id, target) {
   if(busy)return;
   var refs = ruleRefs(config.rules[index]), from = refs.indexOf(id), to = refs.indexOf(target);
   if (from < 0) assignServer(id,index);
   else if (to >= 0 && from !== to) moveServer(index,from,to);
   clearDropState();
  }
  function ruleViewKey(rule, index) {
   function sig(r) { return JSON.stringify([(r.domains || []).slice().sort(),(r.ips||[]).slice().sort(),(r.sets||[]).slice().sort(),(r.lists||[]).slice().sort(),r.network||'',(r.ports||[]).slice().sort(),(r.zapretL7||[]).slice().sort()]); }
   var signature = sig(rule), occurrence = 0;
   for (var n = 0; n < index; n++) if (sig(config.rules[n]) === signature) occurrence++;
   return signature + ':' + occurrence;
  }
  function ruleView(rule) {
   if (!ruleViews.has(rule)) ruleViews.set(rule, { collapsed:savedRuleViews[ruleViewKey(rule,config.rules.indexOf(rule))] !== false, serversCollapsed:savedServerViews[ruleViewKey(rule,config.rules.indexOf(rule))] !== false, editing:false, draft:'' });
   return ruleViews.get(rule);
  }
  function rememberRuleViews() {
   var next = {}, serverNext = {};
   config.rules.forEach(function(rule,index) { var state=ruleView(rule),key=ruleViewKey(rule,index);if (!state.collapsed) next[key] = false; if(!state.serversCollapsed)serverNext[key]=false; });
   savedRuleViews = next; savedServerViews=serverNext;
   try { localStorage.setItem('nadkop.rules.collapsed.v1',JSON.stringify(next)); localStorage.setItem('nadkop.servers.collapsed.v1',JSON.stringify(serverNext)); } catch (e) {}
  }
  function preferredServerIndex(rule) {
   var chosen=serversForRule(rule),probe=ruleView(rule).probe,mode=(rule.selection||{}).mode||'priority';
   if(!probe || probe.mode!==mode || probe.error)return 0;
   var best=-1;
   chosen.forEach(function(server,index){
    var result=probe.results&&probe.results[server.id];
    if(!server.available||!result||!result.available)return;
    if(best<0 || mode!=='priority'&&result.delayMs<probe.results[chosen[best].id].delayMs)best=index;
   });
   return best<0?0:best;
  }
  function updateServerVisibility(rule) {
   var index=config.rules.indexOf(rule);if(index<0)return;
   var section=ruleBox.querySelector('[data-rule-index="'+index+'"]');if(!section)return;
   var list=section.querySelector('.nk-rule-servers');if(!list)return;
   var multiple=list.children.length>1,collapsed=multiple&&ruleView(rule).serversCollapsed,preferred=preferredServerIndex(rule);
   list.setAttribute('data-collapsed',String(collapsed));
   Array.from(list.children).forEach(function(row,i){
    row.hidden=collapsed&&i!==preferred;
    var position=row.querySelector('.nk-server-position'),label=collapsed?(i+1)+' of '+list.children.length:String(i+1);
    position.textContent=label;position.setAttribute('aria-label',collapsed?'Server '+label:'Order '+(i+1));
   });
  }
  function probeKey(rule) { return JSON.stringify([ruleRefs(rule),(rule.selection || {}).mode || 'priority',(rule.selection || {}).url || '']); }
  function isProbeBusy(message) {
   return /\bprobe\s+(?:is\s+)?already running\b/i.test(String(message || ''));
  }
  function probeErrorText(message) {
   if(isProbeBusy(message))return 'Probe busy';
   if(/load servers/.test(message))return 'Subscription unavailable';
   if(/timeout|timed out|expired/i.test(message))return 'Probe timed out';
   if(/Xray/.test(message))return 'Xray launch error';
   return message||'No response from the router';
  }
  function probeText(rule,id) {
   var state = ruleView(rule).probe;
   if (!state) return '';
   var result = state.results && state.results[id];
   if (!result) return state.errors&&state.errors[id]?probeErrorText(state.errors[id]):state.pending?'Checking…':state.error?probeErrorText(state.error):'';
   return result.available ? (state.mode === 'priority' ? 'Available' : result.delayMs + ' ms') : 'Unavailable';
  }
  function probeBadge(rule,id) {
   var badge=E('small',{'class':'nk-probe-result','data-probe-id':id}); updateProbeBadge(badge,rule,id);return badge;
  }
  function updateProbeBadge(el,rule,id) {
   var state=ruleView(rule).probe,result=state&&state.results&&state.results[id];
   var error=state&&(state.errors&&state.errors[id]||state.error);
   var status=result?(result.available?'ok':'error'):error?'error':state&&state.pending?'pending':'idle';
   var text=probeText(rule,id);el.setAttribute('data-state',status);el.title=result&&result.reason||error||'';
   domReplace(el,text?[picker.icon({ok:'circle-check',error:'circle-x',pending:'loader-circle'}[status]||'circle-alert'),document.createTextNode(text)]:[]);
  }
  function paintProbe(rule) {
   var index = config.rules.indexOf(rule), state = ruleView(rule).probe;
   if (index<0) return;
   var row = ruleBox.querySelector('[data-rule-index="' + index + '"]');
   if (!row) return;
   row.querySelectorAll('[data-probe-id]').forEach(function(el) { updateProbeBadge(el,rule,el.getAttribute('data-probe-id')); });
   var refresh=row.querySelector('.nk-server-refresh');
   if(refresh){
    refresh.setAttribute('aria-busy',String(!!(state&&state.pending)));
    if(busy&&Object.prototype.hasOwnProperty.call(refresh,'_nadkopDisabled'))refresh._nadkopDisabled=!!(state&&state.pending)||!ruleRefs(rule).length;
    else refresh.disabled=busy||!!(state&&state.pending)||!ruleRefs(rule).length;
   }
   updateServerVisibility(rule);
  }
  function runProbeQueue() {
   if (probeRunning || !probeQueue.length || !root.isConnected) return;
   var rule = probeQueue.shift(), key = probeKey(rule), state = ruleView(rule).probe;
   if (config.rules.indexOf(rule)<0 || rule.action!=='proxy' || !ruleRefs(rule).length) { runProbeQueue(); return; }
   probeRunning = true;
   var mode = (rule.selection || {}).mode || 'priority', url = mode === 'url' ? rule.selection.url : '';
   var refs = ruleRefs(rule).slice(); state.results = {}; state.errors={}; state.mode = mode;
   function requestBatch(refs,attempt) {
    if(probeKey(rule)!==key||ruleView(rule).probe!==state)return Promise.resolve({results:{}});
    return checked(api.probe(refs,mode,url)).then(function(result){
     if(!result.results)throw new Error('No response from the router');return result;
    }).catch(function(err){
     var message=err.message||String(err);
     if(attempt<8&&isProbeBusy(message)||attempt<1&&/load servers|timeout|timed out|expired/i.test(message))
      return new Promise(function(resolve){setTimeout(resolve,Math.min(4000,1000*(attempt+1)));}).then(function(){return requestBatch(refs,attempt+1);});
     throw err;
    });
   }
   function batch(offset) {
    if (offset >= refs.length || probeKey(rule)!==key || ruleView(rule).probe !== state) return Promise.resolve();
    var members=refs.slice(offset,offset+4);
    return requestBatch(members,0).then(function(result) {
     if (probeKey(rule)!==key || ruleView(rule).probe !== state) return;
     Object.assign(state.results,result.results || {});
    }).catch(function(err){
     if(probeKey(rule)===key&&ruleView(rule).probe===state)members.forEach(function(id){state.errors[id]=err.message||String(err);});
    }).then(function(){paintProbe(rule);return batch(offset+4);});
   }
   batch(0).then(function() {state.pending=false;}).catch(function(err) {
    if (probeKey(rule)===key && ruleView(rule).probe === state) {state.pending=false;state.error=err.message;}
   }).finally(function() { probeRunning=false;paintProbe(rule);runProbeQueue(); });
  }
  function checkRule(rule, delay) {
   var view = ruleView(rule); clearTimeout(view.probeTimer);
   view.probe = {pending:true}; paintProbe(rule);
   view.probeTimer = setTimeout(function() {
    if (!root.isConnected) return;
    if (probeQueue.indexOf(rule)<0) probeQueue.push(rule); runProbeQueue();
   },delay || 0);
  }
  var dnsUpstreamPresets = [
   ['', 'Router default (127.0.0.1 — local/ISP DNS)'],
   ['https+local://1.1.1.1/dns-query', 'Cloudflare DoH (1.1.1.1)'],
   ['tls+local://1.1.1.1:853', 'Cloudflare DoT (1.1.1.1:853)'],
   ['https+local://9.9.9.9/dns-query', 'Quad9 DoH (9.9.9.9)'],
   ['https+local://94.140.14.14/dns-query', 'AdGuard DoH (94.140.14.14)']
  ];
  function isPresetDNSURL(value) {
   return dnsUpstreamPresets.some(function(item) { return item[0] === value; });
  }
  function dnsUpstreamEditor() {
   var savedURL = (config.transparent.dnsUpstreamURL || '').trim();
   var isCustom = savedURL !== '' && !isPresetDNSURL(savedURL);
   var testSeq = 0;
   var statusEl = E('small', { 'class': 'nk-probe-result nk-dns-test-status', role: 'status', 'aria-live': 'polite', 'data-state': 'idle' });
   var customInput = input(isCustom ? savedURL : '', function(v) {
    resetStatus();
    if (presetSel.value === '__custom__') networkValue('dnsUpstreamURL', v);
   });
   customInput.setAttribute('placeholder', 'https+local://1.1.1.1/dns-query');
   customInput.setAttribute('aria-label', 'Custom encrypted DNS upstream URL');
   customInput.hidden = !isCustom;
   function resetStatus() {
    testSeq++;
    statusEl.setAttribute('data-state', 'idle');
    statusEl.title = '';
    domReplace(statusEl, []);
    testBtn.disabled = false;
    testBtn.setAttribute('aria-busy', 'false');
   }
   function currentDNSURL() {
    return presetSel.value === '__custom__' ? (customInput.value || '').trim() : presetSel.value;
   }
   var presetSel = select(isCustom ? '__custom__' : savedURL,
    dnsUpstreamPresets.concat([['__custom__', 'Custom URL...']]),
    function(value) {
     resetStatus();
     if (value === '__custom__') {
      customInput.hidden = false;
      networkValue('dnsUpstreamURL', customInput.value || '');
      customInput.focus();
     } else {
      customInput.hidden = true;
      networkValue('dnsUpstreamURL', value);
     }
    });
   var testBtn = E('button', {
    type: 'button',
    'class': 'cbi-button cbi-button-neutral nk-action nk-dns-test',
    'aria-busy': 'false',
    click: function() {
     var target = currentDNSURL();
     if (presetSel.value === '__custom__' && !target) {
      resetStatus();
      var emptyMsg = 'Enter a custom https+local:// or tls+local:// URL';
      statusEl.setAttribute('data-state', 'error');
      statusEl.title = emptyMsg;
      domReplace(statusEl, [picker.icon('circle-x'), document.createTextNode(emptyMsg)]);
      customInput.focus();
      return;
     }
     var seq = ++testSeq;
     var upstream = (config.transparent.dnsUpstream || '127.0.0.1').trim();
     var allowIPv6 = !!config.transparent.ipv6;
     testBtn.disabled = true;
     testBtn.setAttribute('aria-busy', 'true');
     statusEl.setAttribute('data-state', 'pending');
     statusEl.title = '';
     domReplace(statusEl, [picker.icon('loader-circle'), document.createTextNode('Testing…')]);
     api.test_dns(target, upstream, allowIPv6).then(function(res) {
      if (seq !== testSeq || !statusEl.isConnected) return;
      if (res && res.ok) {
       statusEl.setAttribute('data-state', 'ok');
       statusEl.title = (target ? '' : (upstream + ':53 · ')) + (res.answersCount || 0) + ((res.answersCount === 1) ? ' answer' : ' answers');
       domReplace(statusEl, [picker.icon('circle-check'), document.createTextNode('OK · ' + (res.latencyMs || 0) + ' ms')]);
      } else {
       var errText = (res && res.error) || 'DNS test failed';
       statusEl.setAttribute('data-state', 'error');
       statusEl.title = errText;
       domReplace(statusEl, [picker.icon('circle-x'), document.createTextNode(errText)]);
      }
     }).catch(function(err) {
      if (seq !== testSeq || !statusEl.isConnected) return;
      var msg = (err && err.message) || String(err || 'DNS test failed');
      statusEl.setAttribute('data-state', 'error');
      statusEl.title = msg;
      domReplace(statusEl, [picker.icon('circle-x'), document.createTextNode(msg)]);
     }).finally(function() {
      if (seq !== testSeq) return;
      testBtn.disabled = false;
      testBtn.setAttribute('aria-busy', 'false');
     });
    }
   }, [picker.icon('refresh-cw'), 'Test DNS']);
   presetSel.setAttribute('aria-label', 'Encrypted DNS upstream URL');
   return E('div', { 'class': 'nk-dns-preset' }, [
    E('div', { 'class': 'nk-dns-preset-row' }, [presetSel, testBtn, statusEl]),
    customInput
   ]);
  }
  function openExitCheckModal(servers, title) {
   var targets = (servers || []).filter(function(s) { return s && s.id; });
   if (!targets.length) return;
   var closed = false, running = false;
   var statusLine = E('p', { 'class': 'nk-exit-status', role: 'status', 'aria-live': 'polite' });
   var urlInput = E('input', {
    type: 'url',
    'class': 'cbi-input-text',
    placeholder: 'https://example.com',
    'aria-label': 'URL to test through selected server',
    keydown: function(ev) { if (ev.key === 'Enter') { ev.preventDefault(); runCheck('url'); } }
   });
   var rowEls = {};
   var listEl = E('ul', { 'class': 'nk-exit-list' }, targets.map(function(server) {
    var outcome = E('div', { 'class': 'nk-exit-outcome', 'data-state': 'idle' });
    rowEls[server.id] = outcome;
    var region = picker.country(server);
    return E('li', { 'class': 'nk-exit-item' }, [
     E('span', { 'class': 'nk-exit-server' }, [
      picker.flag(region, config.picker.emojiStyle),
      E('span', {}, [server.name || server.tag || server.id])
     ]),
     outcome
    ]);
   }));
   function isClosed() { return closed || !listEl.isConnected; }
   function setBusy(state) {
    running = state;
    exitBtn.disabled = state;
    urlBtn.disabled = state;
    exitBtn.setAttribute('aria-busy', String(state));
    urlBtn.setAttribute('aria-busy', String(state));
   }
   function renderOutcome(el, mode, res, errMsg) {
    if (errMsg) {
     el.setAttribute('data-state', 'error');
     domReplace(el, [picker.icon('circle-x'), E('span', {}, [probeErrorText(errMsg)])]);
     return;
    }
    if (!res) {
     el.setAttribute('data-state', 'pending');
     domReplace(el, [picker.icon('loader-circle'), E('span', {}, ['Checking…'])]);
     return;
    }
    if (mode === 'url') {
     var isRedirect = res.statusCode >= 300 && res.statusCode < 400;
     var ok = !!res.ok;
     var label = res.statusCode ? ('HTTP ' + res.statusCode + ' · ' + (res.latencyMs || 0) + ' ms') : (res.error || 'Failed');
     var iconName = ok ? (isRedirect ? 'arrow-right' : 'circle-check') : 'circle-x';
     var parts = [picker.icon(iconName), E('span', {}, [
      label,
      isRedirect && res.finalURL ? E('small', { 'class': 'nk-exit-redirect' }, ['→ ' + res.finalURL]) : ''
     ].filter(Boolean))];
     el.setAttribute('data-state', ok ? 'ok' : 'error');
     domReplace(el, parts);
     return;
    }
    if (res.ok) {
     var cc = (res.countryCode || '').toUpperCase();
     var text = [cc, res.exitIP, (res.latencyMs || 0) + ' ms'].filter(Boolean).join(' · ');
     var children = [picker.icon('circle-check')];
     if (cc && cc !== 'XX' && cc !== 'T1') children.push(picker.flag(picker.country({ location: { countryCode: cc } }), config.picker.emojiStyle));
     children.push(E('span', {}, [text]));
     el.setAttribute('data-state', 'ok');
     domReplace(el, children);
    } else {
     el.setAttribute('data-state', 'error');
     domReplace(el, [picker.icon('circle-x'), E('span', {}, [res.error || 'Exit check failed'])]);
    }
   }
   function runCheck(mode) {
    if (isClosed() || running) return;
    var testURL = mode === 'url' ? (urlInput.value || '').trim() : '';
    if (mode === 'url' && !testURL) {
     statusLine.textContent = 'Enter an HTTP or HTTPS URL to test through the selected server.';
     urlInput.focus();
     return;
    }
    setBusy(true);
    statusLine.textContent = mode === 'url' ? ('Testing ' + testURL + '…') : 'Checking exit IP and country…';
    targets.forEach(function(s) { renderOutcome(rowEls[s.id], mode, null, ''); });
    var refs = targets.map(function(s) { return s.id; });
    function requestBatch(batchRefs, attempt) {
     if (isClosed()) return Promise.resolve({ results: {} });
     return checked(api.check_exit(batchRefs, mode, testURL)).then(function(result) {
      if (!result || !result.results) throw new Error('No response from the router');
      return result;
     }).catch(function(err) {
      var msg = (err && err.message) || String(err);
      if (attempt < 5 && isProbeBusy(msg)) {
       return new Promise(function(resolve) { setTimeout(resolve, 1000 * (attempt + 1)); }).then(function() { return requestBatch(batchRefs, attempt + 1); });
      }
      throw err;
     });
    }
    function next(offset) {
     if (isClosed() || offset >= refs.length) return Promise.resolve();
     var batchRefs = refs.slice(offset, offset + 4);
     return requestBatch(batchRefs, 0).then(function(result) {
      if (isClosed()) return;
      batchRefs.forEach(function(id) {
       var entry = result.results && result.results[id];
       renderOutcome(rowEls[id], mode, entry, entry ? '' : 'No result returned');
      });
     }).catch(function(err) {
      if (isClosed()) return;
      var msg = (err && err.message) || String(err);
      batchRefs.forEach(function(id) { renderOutcome(rowEls[id], mode, null, msg); });
     }).then(function() { return next(offset + 4); });
    }
    next(0).then(function() {
     if (!isClosed()) statusLine.textContent = mode === 'url' ? 'URL test finished.' : 'Exit check finished.';
    }).finally(function() {
     if (!isClosed()) setBusy(false);
    });
   }
   var exitBtn = E('button', { type: 'button', 'class': 'cbi-button cbi-button-apply nk-action', click: function() { runCheck('exit'); } }, [picker.icon('globe'), 'Check exit IP']);
   var urlBtn = E('button', { type: 'button', 'class': 'cbi-button cbi-button-neutral nk-action', click: function() { runCheck('url'); } }, [picker.icon('search'), 'Test URL']);
   var closeBtn = E('button', { type: 'button', 'class': 'cbi-button cbi-button-neutral', click: function() { closed = true; ui.hideModal(); } }, ['Close']);
   var modal = ui.showModal(title || 'Check VPN exit & URL', [
    E('p', {}, ['Checks run on demand through each selected server without interrupting active traffic or adding background polling.']),
    E('div', { 'class': 'nk-exit-controls' }, [exitBtn, urlInput, urlBtn]),
    statusLine,
    listEl,
    E('div', { 'class': 'right' }, [closeBtn])
   ], 'nk-exit-modal');
   if (modal && modal.addEventListener) {
    modal.addEventListener('remove', function() { closed = true; });
   }
   runCheck('exit');
  }
  var zapretL7Protocols = ['http', 'tls', 'quic', 'wireguard', 'dht', 'discord', 'stun', 'unknown'];
  var zapretL7UDPOnly = { quic: true, wireguard: true, dht: true, discord: true, stun: true };
  var zapretL7Domainless = { wireguard: true, dht: true, discord: true, stun: true, unknown: true };
  function ruleHasActiveTransport(rule, action) {
   var conditions = ruleMatchers(rule);
   if (!conditions.transport) return false;
   var effectiveAction = action || rule.action;
   return !!(rule.network || (rule.ports && rule.ports.length) || (effectiveAction === 'zapret' && rule.zapretL7 && rule.zapretL7.length));
  }
  function isZapretUDPOnlyRule(rule) {
   var conditions = ruleMatchers(rule);
   if (['domains','ips','sets','lists'].some(function(key){return conditions[key]&&(rule[key]||[]).length;})) return false;
   if (!conditions.transport) return false;
   if (rule.network === 'udp') return true;
   if (!rule.network && (rule.zapretL7 || []).length) return rule.zapretL7.every(function(p){return !!zapretL7UDPOnly[p];});
   return false;
  }
  function actionReason(rule,action) {
   if(action!=='zapret')return '';
   if(!/^[a-zA-Z0-9_.:-]{1,15}$/.test(config.wanInterface||''))return 'For Zapret, specify the WAN device in settings.';
   if(!(config.zapretArgs||[]).length&&!isZapretUDPOnlyRule(rule))return 'For Zapret, specify the WAN device and strategy in settings.';
   if(!ruleMatchers(rule).sets||!(rule.sets||[]).length)return '';
   return zapretSetReason(rule.sets);
  }
  function zapretSetReason(sets) {
   if(!geoCatalogue)return 'Loading Zapret compatibility of sets.';
   for(var set of sets||[]) {
    var item=(geoCatalogue.items||[]).find(function(candidate){return candidate.id===set;});
    if(!item)return 'Set "'+set+'" is missing from the loaded database.';
    if(item.unsupported)return set+': '+item.unsupported;
    if(!item.zapret)return '"'+set+'": Xray (VPN) only. For Zapret, turn off "Sets" or choose a compatible set.';
   }
   return '';
  }
  function matcherReason(rule,key) {
   if(key!=='sets'||ruleMatchers(rule).sets||!(rule.sets||[]).length)return '';
   for(var set of rule.sets||[]){var item=(geoCatalogue&&geoCatalogue.items||[]).find(function(candidate){return candidate.id===set;});if(item&&item.unsupported)return set+': '+item.unsupported;}
   return rule.action==='zapret'?zapretSetReason(rule.sets):'';
  }
  function paintActionCompatibility() {
   config.rules.forEach(function(rule,index){
    var section=ruleBox.querySelector('[data-rule-index="'+index+'"]');if(!section)return;
    section.querySelectorAll('[data-rule-action]').forEach(function(control){
     var reason=actionReason(rule,control.getAttribute('data-rule-action'));
     control.title=reason;control.disabled=busy||!!reason;
     if(reason&&rule.action===control.getAttribute('data-rule-action'))control.setAttribute('aria-describedby','nk-action-reason-'+index);else control.removeAttribute('aria-describedby');
    });
    section.querySelectorAll('[data-matcher-key]').forEach(function(control){var reason=matcherReason(rule,control.getAttribute('data-matcher-key'));control.disabled=busy||!!reason;control.title=reason;});
    var note=section.querySelector('.nk-action-reason');if(note) {note.textContent=actionNotice(rule);note.hidden=!note.textContent;}
    var reasonHelp=section.querySelector('.nk-action-help'), reason=actionReason(rule,'zapret');
    if(reasonHelp) {
     var summary=reasonHelp.querySelector('summary');
     reasonHelp.querySelector('p').textContent=reason||'Zapret is available.';
     section.querySelector('#nk-zapret-help-'+index).textContent=reason||'Zapret is available.';
     summary.setAttribute('aria-label',reason?'Why Zapret is unavailable':'Zapret is available');
     summary.tabIndex=reason?0:-1;
     reasonHelp.hidden=!reason&&!reasonHelp.contains(document.activeElement);
    }
   });
  }
  function actionNotice(rule) {return (rule.action==='zapret'?actionReason(rule,'zapret'):'')||matcherReason(rule,'sets');}
  function ruleIssue(rule) {
   var conditions=ruleMatchers(rule);
   var hasTarget=['domains','ips','sets','lists'].some(function(key){return conditions[key]&&(rule[key]||[]).length;});
   if(!hasTarget&&!ruleHasActiveTransport(rule))
    return {field:'matchers',message:'No match target specified. Add a domain, IP/CIDR, set, list, or transport filter — any single field is enough.'};
   if(conditions.lists)for(var listName of rule.lists||[]) {
    if(!(config.lists||[]).some(function(item){return item.name===listName;}))
     return {field:'lists',message:'List "'+listName+'" is not defined. Add it in Settings -> Remote lists.'};
   }
   if(rule.action==='proxy'&&!rule.node&&!ruleRefs(rule).length)
    return {field:'action',message:'For the "VPN" action, select a connection with the "Select server" button.'};
   var items=geoCatalogue&&geoCatalogue.items;
   if(items&&conditions.sets)for(var set of rule.sets||[]) {
    var item=items.find(function(candidate){return candidate.id===set;});
    if(item&&item.unsupported)return {field:'sets',message:set+': '+item.unsupported};
    if(item&&rule.action==='zapret'&&item.zapret===false)
     return {field:'sets',message:'Set "'+set+'" is incompatible with Zapret. Choose a different action or remove the set.'};
   }
   var stored=ruleView(rule).validation;
   return stored&&stored.signature===JSON.stringify(rule)?stored:null;
  }
  function paintRuleErrors() {
   if(!ruleBox)return;
   config.rules.forEach(function(rule,index){
    var section=ruleBox.querySelector('[data-rule-index="'+index+'"]');if(!section)return;
    section.querySelectorAll('.nk-rule-error').forEach(function(el){el.remove();});
    section.querySelectorAll('.nk-field-invalid').forEach(function(el){el.classList.remove('nk-field-invalid');});
    section.querySelectorAll('[data-nk-invalid]').forEach(function(el){el.removeAttribute('aria-invalid');el.removeAttribute('aria-describedby');el.removeAttribute('data-nk-invalid');});
    var issue=ruleIssue(rule);if(!issue)return;
    var fields=issue.field==='matchers'?['matchers']:[issue.field],first;
    fields.forEach(function(field){
     var box=section.querySelector('[data-rule-field="'+field+'"]');if(!box)return;
     if(!first)first=box;box.classList.add('nk-field-invalid');
     box.querySelectorAll('input,textarea,select,button').forEach(function(el){el.setAttribute('aria-invalid','true');el.setAttribute('aria-describedby','nk-rule-error-'+index);el.setAttribute('data-nk-invalid','');});
    });
    var error=E('p',{'class':'nk-rule-error',id:'nk-rule-error-'+index,role:'alert'},[issue.message]);
    (first&&first.querySelector('.cbi-value-field')||section.querySelector('.nk-rule-body')).append(error);
   });
  }
  function revealRuleError(index) {
   var rule=config.rules[index];if(!rule)return;
   ruleView(rule).collapsed=false;var issue=ruleIssue(rule);
   if(issue&&['domains','ips','sets','lists'].indexOf(issue.field)>=0){ruleMatchers(rule)[issue.field]=true;if(ruleView(rule).validation)ruleView(rule).validation.signature=JSON.stringify(rule);}
   if(issue&&['network','ports','zapretL7','transport'].indexOf(issue.field)>=0){ruleMatchers(rule).transport=true;if(ruleView(rule).validation)ruleView(rule).validation.signature=JSON.stringify(rule);}
   rememberRuleViews();rules();
   var tab=root.querySelector('#nadkop-tab-rules');if(tab)tab.click();
   setTimeout(function(){
    var section=ruleBox.querySelector('[data-rule-index="'+index+'"]');if(!section)return;
    section.scrollIntoView({block:'center'});
    var control=section.querySelector('[aria-invalid=true]');if(control)control.focus({preventScroll:true});
   },0);
  }
  function ruleName(rule, index) { return (rule.name || '').trim() || 'Rule ' + (index + 1); }
  function clearDropState() {
   root.querySelectorAll('.is-over,.is-target').forEach(function(el) { el.classList.remove('is-over', 'is-target'); });
   renderPool();
  }
  function assignServer(id, index) {
   if (busy) return;
   var server = nodeTags.find(function(s) { return s.id === id; });
   if (!server || !server.available || server.separator) return;
   if (index < 0 || !config.rules[index]) {
    notifyError(new Error('First click "Select server" in the target rule or drag the card directly into the rule.')); return;
   }
   var rule = config.rules[index], refs = serversForRule(rule).map(function(s) { return s.id; }).filter(Boolean);
   if (refs.indexOf(id) >= 0) return;
   if (refs.length>=16) { notifyError(new Error('No more than 16 servers per rule')); return; }
   refs.push(id); setRuleRefs(rule,refs);
   ruleView(rule).collapsed = false; rememberRuleViews(); selectedRule = index; changed(); rules(); renderPool(); checkRule(rule);
   if (window.matchMedia('(max-width:950px)').matches) ruleBox.querySelector('[data-rule-index="' + index + '"]').scrollIntoView({ behavior: 'smooth', block: 'start' });
  }
  function chooseRule(index) {
   selectedRule = index; rules(); renderPool();
   if (window.matchMedia('(max-width:950px)').matches) serverPool.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }
  function pinned(id) { return config.picker.pinned.indexOf(id) >= 0; }
  function pinServer(id, control) {
   if (busy) return;
   control = document.activeElement === control ? control : null;
   var cards = Array.from(poolList.querySelectorAll('.nk-server-card')), position = cards.findIndex(function(el) { return el.getAttribute('data-server-id') === id; });
   if (pinned(id)) config.picker.pinned = config.picker.pinned.filter(function(ref) { return ref !== id; });
   else {
    config.picker.pinned.push(id);
   }
   changed(); renderPool();
   var remaining = Array.from(poolList.querySelectorAll('.nk-server-card'));
   var card = remaining.find(function(el) { return el.getAttribute('data-server-id') === id; }) || remaining[Math.min(position, remaining.length - 1)];
   restoreActionFocus(control, card || serverPool, '.nk-pin:not(:disabled)', '.nk-picker-search');
  }
  function renderPool() {
   poolTarget.textContent = selectedRule >= 0 && config.rules[selectedRule] ? 'Server for "' + ruleName(config.rules[selectedRule], selectedRule) + '"' : '';
   poolTarget.hidden = !poolTarget.textContent;
   var connections = nodeTags.filter(function(s) { return !s.separator; });
   var labels = new Map(), counts = new Map();
   connections.forEach(function(s) {
    var label=(s.name||s.tag||'Server')+' · '+(sourceTitle(s.source)||'Local nodes');
    labels.set(s.id,label);counts.set(label,(counts.get(label)||0)+1);
   });
   var occurrences = new Map();
   connections.forEach(function(s) {
    var label=labels.get(s.id), number=(occurrences.get(label)||0)+1;occurrences.set(label,number);
    if(counts.get(label)>1)labels.set(s.id,label+' · '+number);
   });
   var active = connections.filter(function(s) { return s.available; }).length;
   poolCount.textContent = active + ' in subscriptions' + (connections.length > active ? ' · ' + (connections.length - active) + ' unavailable' : '');
   var query = poolQuery.toLocaleLowerCase(), sourceOrder = [];
   config.sources.forEach(function(s) { if (sourceOrder.indexOf(s.name) < 0) sourceOrder.push(s.name); });
   nodeTags.forEach(function(s) { if (sourceOrder.indexOf(s.source) < 0) sourceOrder.push(s.source); });
   var visible = nodeTags.filter(function(s) {
    var region = picker.country(s);
    return (!poolSource || s.source === poolSource) && (!onlyPinned || pinned(s.id)) &&
     (!query || ((s.name || s.tag || '') + ' ' + s.protocol + ' ' + (s.transport || '') + ' ' + sourceTitle(s.source) + ' ' + region.label + ' ' + region.name + ' ' + region.city + ' ' + region.code).toLocaleLowerCase().indexOf(query) >= 0);
   }).sort(function(a, b) {
    if (a.source !== b.source) return sourceOrder.indexOf(a.source) - sourceOrder.indexOf(b.source);
    if (a.available !== b.available) return a.available ? -1 : 1;
    return (a.position || 0) - (b.position || 0);
   });
   domReplace(poolList, visible.length ? visible.map(function(s) {
    var usage = config.rules.filter(function(rule) { return rule.action === 'proxy' && serversForRule(rule).some(function(server) { return server.id === s.id; }); }).length;
    var chosen = selectedRule >= 0 && config.rules[selectedRule] ? serversForRule(config.rules[selectedRule]) : [];
    return picker.card(s, { emojiStyle: config.picker.emojiStyle, onDragEnd: clearDropState, draggable: true, hideSource: !!poolSource, sourceTitle:sourceTitle(s.source), isBusy: function() { return busy; },
     accessibleName:labels.get(s.id),
     pinned: pinned(s.id), usage: usage, selected: chosen.some(function(server) { return server.id === s.id; }),
     onSelect: function(id) { assignServer(id, selectedRule); }, onPin: pinServer });
   }) : [E('div', { 'class': 'nk-picker-empty' }, [nodeTags.length ? 'Nothing found' : 'No connections'])]);
  }
  function renderPoolFilters() {
   var names = [];
   nodeTags.forEach(function(s) { if (names.indexOf(s.source) < 0) names.push(s.source); });
   if (poolSource && names.indexOf(poolSource) < 0) poolSource = '';
   var sourceFilter = select(poolSource, [['', 'All subscriptions']].concat(names.sort().map(function(name) { return [name, sourceTitle(name)]; })), function(v) { poolSource = v; renderPool(); });
   sourceFilter.setAttribute('aria-label', 'Subscription filter');
   domReplace(poolFilters, [sourceFilter,
    E('button', { type: 'button', 'class': 'cbi-button ' + (onlyPinned ? 'cbi-button-action' : 'cbi-button-neutral') + ' nk-action' + (onlyPinned ? ' is-active' : ''), 'aria-pressed': onlyPinned ? 'true' : 'false',
     click: function(ev) { var control=document.activeElement===ev.currentTarget?ev.currentTarget:null;onlyPinned = !onlyPinned; renderPoolFilters(); renderPool(); restoreActionFocus(control,poolFilters,'button','button'); } }, [picker.icon('pin'), 'Pinned'])]);
  }
  function fetchNodes() {
   return checked(api.nodes()).then(function(result) {
    nodeTags = result.nodes || []; rules(); renderPoolFilters(); renderPool();
   });
  }
  var geoPresets = [
   {
    id: 'loyalsoldier',
    label: 'Loyalsoldier (default, global)',
    geositeURL: 'https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat',
    geoipURL: 'https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat',
    note: '~12.2 + 16.1 MiB. Includes geosite:discord (28 domains), youtube, telegram, google-gemini, geoip:ru, and country sets. Use rule L4/L7 fields for Discord voice UDP ranges.'
   },
   {
    id: 'geo-slim',
    label: 'geo-slim (RU lists, compact)',
    geositeURL: 'https://github.com/xmaxcher/geo-slim/releases/latest/download/geosite.dat',
    geoipURL: 'https://github.com/xmaxcher/geo-slim/releases/latest/download/geoip.dat',
    note: '~6.5 + 1.8 MiB. RU-focused (ru-blocked, ru-available-only-inside, re-filter, geoip:ru). No discord, youtube, or telegram sets.'
   }
  ];
  function formatGeoBytes(bytes) {
   if (!bytes || bytes <= 0) return '';
   if (bytes >= 1048576) return (bytes / 1048576).toFixed(1) + ' MiB';
   if (bytes >= 1024) return Math.round(bytes / 1024) + ' KiB';
   return bytes + ' B';
  }
  function geoPresetID(geositeURL, geoipURL) {
   for (var i = 0; i < geoPresets.length; i++) {
    var p = geoPresets[i];
    if (p.geositeURL === geositeURL && p.geoipURL === geoipURL) return p.id;
   }
   return 'custom';
  }
  function geoDisplay(item) {
   if (item.kind==='geoip' && /^[a-z]{2}$/.test(item.name)) {
    try { return new Intl.DisplayNames(['en'],{type:'region'}).of(item.name.toUpperCase()) + ' · ' + item.id; } catch(e) {}
   }
   return item.id;
  }
  function loadGeoCatalogue() {
   return checked(api.geodata()).then(function(result) { geoCatalogue=result;renderListSettings();paintActionCompatibility();if(validationAttempted)paintRuleErrors();return result; });
  }
  function openGeoPicker(rule, initialSet) {
   var query='',kind='',onlySelected=false,limit=100;
   var previewID=initialSet||'',previewQuery='',previewToken=0,previewTimer=null,previewCache=null;
   var content=E('div',{'class':'nk-geo-picker'});
   var listPane=E('div',{'class':'nk-geo-list-pane'});
   var results=E('div',{'class':'nk-geo-results'}),message=E('small',{role:'status'});
   var previewPane=E('div',{'class':'nk-geo-preview-pane','aria-live':'polite'});
   var previewBody=E('div',{'class':'nk-geo-preview-body'});
   var previewSearch=input('',function(value){
    previewQuery=value.trim();
    clearTimeout(previewTimer);
    previewTimer=setTimeout(function(){if(previewID&&content.isConnected)loadPreview(previewID,0,false);},150);
   },'search');
   previewSearch.setAttribute('aria-label','Filter set contents');
   previewSearch.setAttribute('placeholder','Filter domains or IPs inside set…');
   var previewHeader=E('div',{'class':'nk-geo-preview-head'});
   var previewMeta=E('div',{'class':'nk-geo-breakdown'});
   var previewStatus=E('small',{role:'status'});
   var previewSearchWrap=E('div',{'class':'nk-geo-preview-search'},[previewSearch]);
   previewPane.append(previewHeader,previewMeta,previewSearchWrap,previewStatus,previewBody);
   function parseSetSelector(id) {
    var s=String(id||'').toLowerCase(),colon=s.indexOf(':');
    if(colon<0)return null;
    var k=s.slice(0,colon),rest=s.slice(colon+1),at=rest.indexOf('@');
    return {id:s,kind:k,base:at<0?rest:rest.slice(0,at),attr:at<0?'':rest.slice(at+1)};
   }
   function setsOverlap(a, b) {
    var pa=parseSetSelector(a),pb=parseSetSelector(b);
    if(!pa||!pb)return false;
    if(pa.id===pb.id)return true;
    if(pa.base!==pb.base)return false;
    if(pa.kind==='geosite'&&pb.kind==='geosite')return pa.attr===''||pb.attr==='';
    if(pa.kind==='mixed'&&pb.kind!=='mixed')return true;
    if(pb.kind==='mixed'&&pa.kind!=='mixed')return true;
    return false;
   }
   function setOverlapInfo(id) {
    var currentRuleIdx=config.rules.indexOf(rule);
    if(Array.isArray(lastShadowing)){
     for(var si=0;si<lastShadowing.length;si++){
      var f=lastShadowing[si];
      if(f&&f.severity==='warning'&&f.ruleIndex===currentRuleIdx&&f.item===id){
       return {text:'Shadowed by Rule '+(f.shadowedBy+1),cls:'is-warn',title:f.message||('Shadowed by Rule '+(f.shadowedBy+1))};
      }
     }
    }
    for(var ri=0;ri<config.rules.length;ri++){
     if(ri===currentRuleIdx)continue;
     var other=config.rules[ri];
     if(!other||!ruleMatchers(other).sets)continue;
     var otherSets=other.sets||[];
     for(var oj=0;oj<otherSets.length;oj++){
      if(setsOverlap(otherSets[oj],id)){
       var label='Overlaps Rule '+(ri+1)+(other.name?' ('+other.name+')':'');
       return {text:otherSets[oj]===id?'In Rule '+(ri+1):'Overlaps Rule '+(ri+1),cls:'is-warn',title:label+': '+otherSets[oj]};
      }
     }
    }
    return null;
   }
   function geoTraitBadge(item) {
    if(!item||(item.kind!=='geosite'&&item.kind!=='mixed'))return null;
    var full=item.fullCount||0,dom=item.domainCount||0,rx=item.regexpCount||0,kw=item.keywordCount||0;
    var domTotal=full+dom+rx+kw;
    if(!domTotal)return null;
    if(full>0&&full===domTotal)return {text:full+(full===1?' exact host':' exact hosts'),cls:'is-warn',title:'Exact hostnames only — subdomains are not included'};
    if(full>0&&full*100>=domTotal*60)return {text:full+'/'+domTotal+' exact hosts',cls:'is-warn',title:'Mostly exact hostnames (no wildcard subdomains)'};
    if(rx>0||kw>0)return {text:(rx+kw)+((rx+kw)===1?' pattern':' patterns'),cls:'is-warn',title:'Contains regexp or keyword entries (Xray VPN only)'};
    if(dom>0&&dom===domTotal)return {text:dom+(dom===1?' wildcard domain':' wildcard domains'),cls:'is-ok',title:'Matches each domain and all its subdomains'};
    return {text:dom+' wild · '+full+' exact',cls:'',title:dom+' wildcard domain(s) (with subdomains) and '+full+' exact host(s)'};
   }
   function findItem(id) {
    var list=geoCatalogue&&geoCatalogue.items||[];
    for(var i=0;i<list.length;i++)if(list[i].id===id)return list[i];
    return {id:id,name:id.split(':').slice(1).join(':'),kind:id.split(':')[0],count:0,zapret:true};
   }
   function isSetBlocked(item) {
    return !!item.unsupported||(rule.action==='zapret'&&!item.zapret);
   }
   function toggleSet(item) {
    rule.sets=rule.sets||[];
    var idx=rule.sets.indexOf(item.id);
    if(idx>=0)rule.sets.splice(idx,1);
    else if(!isSetBlocked(item))rule.sets.push(item.id);
    changed();rules();draw();renderPreviewHeader();
   }
   function renderPreviewHeader() {
    if(!previewID){
     domReplace(previewHeader,[E('strong',{},['Set contents'])]);
     domReplace(previewMeta,[]);
     previewSearchWrap.hidden=true;
     previewStatus.textContent='';
     domReplace(previewBody,[E('p',{'class':'nk-geo-empty'},['Select a set or click the eye icon to inspect its domains and IP ranges.'])]);
     return;
    }
    var item=findItem(previewID),selected=(rule.sets||[]).indexOf(previewID)>=0,blocked=isSetBlocked(item);
    var compatText=item.unsupported?'Unavailable':item.zapret?'Zapret OK':'Xray (VPN) only';
    var compatClass=item.unsupported?'is-error':item.zapret?'is-ok':'is-warn';
    var titleChildren=[E('strong',{},[geoDisplay(item)]),E('span',{'class':'nk-geo-badge '+compatClass},[compatText])];
    var trait=geoTraitBadge(item);
    if(trait)titleChildren.push(E('span',{'class':'nk-geo-badge '+trait.cls,title:trait.title},[trait.text]));
    var overlap=setOverlapInfo(item.id);
    if(overlap)titleChildren.push(E('span',{'class':'nk-geo-badge '+overlap.cls,title:overlap.title},[overlap.text]));
    var toggleBtn=E('button',{type:'button','class':'cbi-button '+(selected?'cbi-button-neutral':'cbi-button-action')+' nk-action',
     disabled:blocked&&!selected?'':null,
     title:item.unsupported||(blocked?'Set is only supported by Xray (VPN)':null),
     click:function(){toggleSet(item);}},[selected?'Remove from rule':'Add to rule']);
    domReplace(previewHeader,[
     E('div',{'class':'nk-geo-preview-title'},titleChildren),
     toggleBtn
    ]);
    previewSearchWrap.hidden=!!item.unsupported;
   }
   function renderPreviewData(data, append) {
    var breakdown=data.breakdown||{};
    var order=[['domain','wildcard domains'],['full','exact hosts'],['plain','keywords'],['regexp','regexp'],['ipv4','IPv4'],['ipv6','IPv6']];
    var chips=order.filter(function(p){return breakdown[p[0]]>0;}).map(function(p){
     var warn=p[0]==='plain'||p[0]==='regexp'||(p[0]==='full'&&(breakdown.full||0)*100>=((breakdown.full||0)+(breakdown.domain||0)+(breakdown.plain||0)+(breakdown.regexp||0))*60);
     return E('span',{'class':'nk-geo-chip'+(warn?' is-warn':'')},[breakdown[p[0]]+' '+p[1]]);
    });
    var domSum=(breakdown.full||0)+(breakdown.domain||0)+(breakdown.plain||0)+(breakdown.regexp||0);
    if((breakdown.full||0)>0&&(breakdown.full||0)*100>=domSum*60){
     chips.push(E('small',{'class':'nk-geo-trait-note'},['Mostly exact hosts: matches only listed hostnames, not arbitrary subdomains.']));
    }
    domReplace(previewMeta,chips);
    if(data.unsupported){
     previewSearchWrap.hidden=true;
     previewStatus.textContent=data.unsupported;
     domReplace(previewBody,[E('p',{'class':'nk-geo-empty'},[data.unsupported])]);
     return;
    }
    previewSearchWrap.hidden=false;
    var existing=append&&previewCache&&previewCache.entries?previewCache.entries:[];
    var entries=existing.concat(data.entries||[]);
    previewCache={entries:entries,filtered:data.filtered||entries.length,total:data.total||entries.length,hasMore:!!data.hasMore};
    previewStatus.textContent=previewCache.filtered
     ? 'Showing '+entries.length+' of '+previewCache.filtered+(previewQuery?' matching (total '+previewCache.total+')':' entries')
     : (previewQuery?'No entries match "'+previewQuery+'"':'No entries available for preview.');
    var list=E('ul',{'class':'nk-geo-entries'},entries.map(function(entry){
     var warn=entry.type==='plain'||entry.type==='regexp';
     return E('li',{'class':'nk-geo-entry'},[
      E('code',{},[entry.value]),
      E('span',{'class':'nk-geo-type'+(warn?' is-warn':'')},[entry.type])
     ]);
    }));
    var nodes=[list];
    if(previewCache.hasMore){
     nodes.push(button('Show more',function(){loadPreview(previewID,entries.length,true);}));
    }
    domReplace(previewBody,nodes);
   }
   function loadPreview(id, offset, append) {
    previewID=id;
    var token=++previewToken;
    if(!append){
     previewCache=null;
     renderPreviewHeader();
     previewStatus.textContent='Loading contents…';
     domReplace(previewBody,[]);
    }
    draw();
    checked(api.geodata(id,previewQuery,offset,100)).then(function(result){
     if(token!==previewToken||!content.isConnected)return;
     if(!Array.isArray(result.entries)&&!result.unsupported){
      previewStatus.textContent='Content preview is unavailable.';
      domReplace(previewBody,[]);
      return;
     }
     renderPreviewData(result,append);
    }).catch(function(err){
     if(token!==previewToken||!content.isConnected)return;
     previewStatus.textContent=err.message||'Failed to load set contents.';
     domReplace(previewBody,[]);
    });
   }
   function draw() {
    var items=(geoCatalogue && geoCatalogue.items || []).filter(function(item) {
     if(onlySelected&&(rule.sets||[]).indexOf(item.id)<0)return false;
     return (!kind||item.kind===kind)&&(!query||(geoDisplay(item)+' '+item.name).toLocaleLowerCase().includes(query));
    });
    items.sort(function(a,b){var ax=a.id.endsWith(':'+query),bx=b.id.endsWith(':'+query);return ax===bx?a.id.localeCompare(b.id):ax?-1:1;});
    message.textContent=items.length ? 'Showing '+Math.min(limit,items.length)+' of '+items.length : geoCatalogue && geoCatalogue.message || 'Nothing found';
    domReplace(results,items.slice(0,limit).map(function(item) {
     var selected=(rule.sets||[]).indexOf(item.id)>=0,unsupported=isSetBlocked(item);
     var trait=geoTraitBadge(item),overlap=setOverlapInfo(item.id);
     var nameChildren=[E('span',{},[selected?'✓ ':'',geoDisplay(item)])];
     if(trait||overlap){
      var badges=[];
      if(trait)badges.push(E('span',{'class':'nk-geo-badge '+trait.cls,title:trait.title},[trait.text]));
      if(overlap)badges.push(E('span',{'class':'nk-geo-badge '+overlap.cls,title:overlap.title},[overlap.text]));
      nameChildren.push(E('span',{'class':'nk-geo-result-meta'},badges));
     }
     var toggleBtn=E('button',{type:'button','class':'cbi-button cbi-button-neutral nk-geo-result'+(overlap?' is-overlap':''),'aria-pressed':String(selected),disabled:unsupported&&!selected?'':null,
      title:item.unsupported|| (unsupported?'Set is only supported by Xray (VPN)':null),click:function(){
       toggleSet(item);
       if(previewID!==item.id){previewQuery='';previewSearch.value='';loadPreview(item.id,0,false);}
      }},[E('span',{'class':'nk-geo-result-main'},nameChildren),E('small',{},[item.count + (item.unsupported?' · unavailable':unsupported?' · Xray (VPN) only':'')])]);
     var inspectBtn=E('button',{type:'button','class':'cbi-button cbi-button-neutral nk-geo-inspect','aria-label':'Inspect '+item.id,title:'Show contents',
      click:function(){previewQuery='';previewSearch.value='';loadPreview(item.id,0,false);}},[picker.icon('eye')]);
     return E('div',{'class':'nk-geo-row'+(previewID===item.id?' is-previewing':'')},[toggleBtn,inspectBtn]);
    }));
    if(items.length>limit)results.append(button('More',function(){limit+=100;draw();}));
   }
   var search=input('',function(value){query=value.trim().toLocaleLowerCase();limit=100;draw();},'search');search.setAttribute('aria-label','Search sets');search.setAttribute('placeholder','discord, github, youtube, telegram…');
   var filter=select('',[['','All'],['mixed','Domains + IP'],['geosite','Sites'],['geoip','IP and countries']],function(value){kind=value;limit=100;draw();});filter.setAttribute('aria-label','Set type');
   var selectedToggle=E('button',{type:'button','class':'cbi-button cbi-button-neutral nk-action','aria-pressed':'false',
    click:function(ev){onlySelected=!onlySelected;ev.currentTarget.setAttribute('aria-pressed',String(onlySelected));ev.currentTarget.classList.toggle('is-active',onlySelected);limit=100;draw();}},['Selected']);
   listPane.append(E('div',{'class':'nk-geo-filters'},[search,filter,selectedToggle]),message,results);
   content.append(E('div',{'class':'nk-geo-layout'},[listPane,previewPane]));
   renderPreviewHeader();
   ui.showModal('Routing sets',[content,E('div',{'class':'right'},[button('Done',function(){clearTimeout(previewTimer);ui.hideModal();})])]);
   var modal=content.closest('.modal,[role="dialog"]');if(modal)modal.classList.add('nk-geo-modal');
   search.focus();
   results.textContent='Loading catalogue…';
   (geoCatalogue?Promise.resolve(geoCatalogue):loadGeoCatalogue()).then(function(){
    if(!content.isConnected)return;
    draw();
    if(previewID)loadPreview(previewID,0,false);
   }).catch(function(err){message.textContent=err.message;results.textContent='';});
  }
  function geoRuleField(rule) {
   var box=E('div',{'class':'nk-set-choices'},(rule.sets||[]).map(function(set){
    return E('span',{'class':'nk-set-chip'},[
     E('button',{type:'button','class':'cbi-button cbi-button-neutral nk-action nk-set-chip-open',title:'Inspect '+set,'aria-label':'Inspect '+set,
      click:function(){openGeoPicker(rule,set);}},[set]),
     E('button',{type:'button','class':'cbi-button cbi-button-neutral nk-action nk-set-chip-remove',title:'Remove set','aria-label':'Remove '+set,
      click:function(){rule.sets=rule.sets.filter(function(value){return value!==set;});changed();rules();}},[picker.icon('x')])
    ]);
   }));
   box.append(button('Add set',function(){openGeoPicker(rule);}));return field('Sets',box);
  }
  function listStatusByName(name) {
   var statuses=geoCatalogue&&Array.isArray(geoCatalogue.lists)?geoCatalogue.lists:[];
   return statuses.find(function(item){return item.name===name;})||null;
  }
  function openListPicker(rule) {
   var content=E('div',{'class':'nk-geo-picker'}),results=E('div',{'class':'nk-geo-results'});
   function draw() {
    var items=config.lists||[];
    if(!items.length){domReplace(results,[E('p',{},['No remote lists configured yet. Add them in Settings -> Remote lists.'])]);return;}
    domReplace(results,items.map(function(item){
     var selected=(rule.lists||[]).indexOf(item.name)>=0,st=listStatusByName(item.name);
     var detail=(item.kind==='ips'?'IP/CIDR':'Domains')+(st&&st.available?' · '+st.count+' entries':' · not downloaded');
     return E('button',{type:'button','class':'cbi-button cbi-button-neutral nk-geo-result','aria-pressed':String(selected),
      click:function(){
       rule.lists=rule.lists||[];var i=rule.lists.indexOf(item.name);if(i>=0)rule.lists.splice(i,1);else rule.lists.push(item.name);changed();rules();draw();
      }},[E('span',{},[selected?'✓ ':'',item.name]),E('small',{},[detail])]);
    }));
   }
   content.append(results);
   ui.showModal('Remote lists',[content,E('div',{'class':'right'},[button('Done',function(){ui.hideModal();})])]);
   draw();
  }
  function listRuleField(rule) {
   var box=E('div',{'class':'nk-set-choices'},(rule.lists||[]).map(function(name){return E('button',{type:'button','class':'cbi-button cbi-button-neutral nk-action',title:'Remove list','aria-label':'Remove list '+name,
    click:function(){rule.lists=rule.lists.filter(function(value){return value!==name;});changed();rules();}},[name,picker.icon('x')]);}));
   box.append(button('Add list',function(){openListPicker(rule);}));return field('Lists',box);
  }
  function renderListSettings() {
   var rows=(config.lists||[]).map(function(list,i){
    var st=listStatusByName(list.name);
    var statusText=st?(st.available?'Loaded: '+st.count+' entries'+(st.updatedAt?' · '+new Date(st.updatedAt*1000).toLocaleString():''):st.error||'Not downloaded yet'):'Not downloaded yet';
    var nameInput=input(list.name||'',function(v){list.name=v.trim();changed();});
    nameInput.setAttribute('aria-label','List name '+(i+1));
    nameInput.setAttribute('placeholder','my-list');
    var urlInput=input(list.url||'',function(v){list.url=v.trim();changed();},'url');
    urlInput.setAttribute('aria-label','List URL '+(i+1));
    urlInput.setAttribute('placeholder','https://example.com/list.txt');
    var kindSelect=select(list.kind||'domains',[['domains','Domains'],['ips','IP / CIDR']],function(v){list.kind=v;changed();});
    kindSelect.setAttribute('aria-label','List type '+(i+1));
    var autoSelect=select(list.autoUpdate?'on':'off',[['off','Disabled'],['on','Enabled']],function(v){list.autoUpdate=v==='on';changed();});
    autoSelect.setAttribute('aria-label','List auto-update '+(i+1));
    var intervalInput=input(list.intervalHours||0,function(v){var n=Number(v);list.intervalHours=Number.isFinite(n)&&n>=0?Math.trunc(n):0;changed();},'number');
    intervalInput.setAttribute('aria-label','List update interval '+(i+1));
    return E('section',{'class':'cbi-section nk-list-item'},[
     E('div',{'class':'nk-rule-head'},[
      E('strong',{},[list.name||'New list '+(i+1)]),
      button('Delete list',function(){
       var used=(config.rules||[]).some(function(r){return (r.lists||[]).indexOf(list.name)>=0;});
       confirmDelete(used?'Delete list "'+list.name+'" (referenced by rules)?':'Delete list "'+(list.name||('#'+(i+1)))+'"?',function(){
        config.lists.splice(i,1);changed();renderListSettings();rules();
       });
      })
     ]),
     E('small',{'class':'nk-list-status',role:'status'},[statusText]),
     field('List name',nameInput,'Unique slug: letters, digits, underscores, or hyphens.'),
     field('List URL',urlInput,'HTTPS URL to a plain-text .txt list (max 2 MiB, 50,000 entries).'),
     field('List type',kindSelect,'Domains emit domain:/full: tokens (Zapret compatible). IP/CIDR supports IPv4 and IPv6.'),
     field('Auto-update list',autoSelect,'When enabled, the updater periodically downloads and validates this list.'),
     field('List interval, hours',intervalInput,'0 — default (24 hours); 1 to 168 — custom interval.')
    ]);
   });
   var addBtn=button('Add list',function(){
    if((config.lists||[]).length>=16)return;
    var n=config.lists.length+1,name='list_'+n;
    while(config.lists.some(function(item){return item.name===name;})){n++;name='list_'+n;}
    config.lists.push({name:name,url:'',kind:'domains',autoUpdate:false,intervalHours:0});
    changed();renderListSettings();
   });
   addBtn.disabled=busy||(config.lists||[]).length>=16;
   var updateBtn=button('Update lists',function(){
    return task(function(){
     listUpdateStatus.textContent='Updating lists…';
     return checked(api.updategeo({},'lists')).then(function(value){
      geoCatalogue=value;listUpdateStatus.textContent='Lists updated.';renderListSettings();paintActionCompatibility();if(validationAttempted)paintRuleErrors();
     }).catch(function(err){
      listUpdateStatus.textContent='List update failed: '+(err.message||String(err));throw err;
     });
    });
   });
   updateBtn.disabled=busy||!(config.lists||[]).length;
   domReplace(listSettingsBox,rows.concat([E('div',{'class':'nk-toolbar'},[addBtn,updateBtn,listUpdateStatus])]));
  }
  function ipEditor(rule) {
   var editor=area((rule.ips||[]).join('\n'),function(value){rule.ips=value.split(/[\s,]+/).filter(Boolean);changed();},2);
   function normalize() {var previous=JSON.stringify(rule.ips||[]);rule.ips=editor.value.split(/[\s,]+/).filter(Boolean).map(function(value){try{if(/^https?:\/\//i.test(value))return new URL(value).hostname.replace(/^\[|\]$/g,'');}catch(e){}return value.toLowerCase();});editor.value=rule.ips.join('\n');if(previous!==JSON.stringify(rule.ips))changed();}
   editor.addEventListener('blur',normalize);editor.addEventListener('paste',function(){setTimeout(normalize,0);});editor.setAttribute('placeholder','1.1.1.1, 10.0.0.0/8, 2001:db8::/32');return editor;
  }
  function renderGeoSettings(result) {
   var settings=config.geodata||{},defaults=result.sources||{};
   var curSite=settings.geositeURL||defaults.geositeURL||'',curIP=settings.geoipURL||defaults.geoipURL||'';
   var currentPreset=geoPresetID(curSite,curIP);
   var sizes=[result.geositeBytes?'geosite '+formatGeoBytes(result.geositeBytes):'',result.geoipBytes?'geoip '+formatGeoBytes(result.geoipBytes):''].filter(Boolean).join(' · ');
   var summaryText=(result.items||[]).length
    ? 'Sets: '+result.items.length+(sizes?' · '+sizes:'')+(result.updatedAt?' · '+new Date(result.updatedAt*1000).toLocaleString():'')
    : result.message||'Databases not loaded yet';
   var lastUpdate=result.lastUpdate;
   var lastUpdateLine=lastUpdate&&lastUpdate.updatedAt
    ? E('p',{'class':'nk-geo-last-update'},['Last automatic update: '+new Date(lastUpdate.updatedAt*1000).toLocaleString()+' · '+(lastUpdate.ok?'OK':(lastUpdate.error||lastUpdate.state))])
    : null;
   var presetNote=E('p',{'class':'cbi-value-description nk-geo-preset-note'},[]);
   function updatePresetNote(id) {
    var p=geoPresets.find(function(x){return x.id===id;});
    presetNote.textContent=p?p.note:'Custom HTTPS URLs for geosite.dat and geoip.dat (max 64 MiB each).';
   }
   var siteInput=input(curSite,function(value){config.geodata=config.geodata||{};config.geodata.geositeURL=value;changed();syncPreset();},'url');
   var ipInput=input(curIP,function(value){config.geodata=config.geodata||{};config.geodata.geoipURL=value;changed();syncPreset();},'url');
   var presetSelect=select(currentPreset,geoPresets.map(function(p){return [p.id,p.label];}).concat([['custom','Custom URLs']]),function(value){
    var p=geoPresets.find(function(x){return x.id===value;});
    if(p){
     config.geodata=config.geodata||{};
     config.geodata.geositeURL=p.geositeURL;
     config.geodata.geoipURL=p.geoipURL;
     siteInput.value=p.geositeURL;
     ipInput.value=p.geoipURL;
     changed();
    }
    updatePresetNote(value);
   });
   function syncPreset() {
    var id=geoPresetID(siteInput.value.trim(),ipInput.value.trim());
    presetSelect.value=id;
    updatePresetNote(id);
   }
   updatePresetNote(currentPreset);
   var children=[
    E('p',{role:'status'},[summaryText]),
    lastUpdateLine,
    field('Source preset',presetSelect),
    presetNote,
    field('Automatic geodatabase updates',select(settings.autoUpdate?'on':'off',[['off','Disabled'],['on','Enabled']],function(value){config.geodata=config.geodata||{};config.geodata.autoUpdate=value==='on';changed();}),'When enabled, the updater refreshes geosite.dat and geoip.dat automatically after saving and applying. Existing rules are validated before replacing active files.'),
    field('Geodatabase update interval, hours',input(settings.intervalHours||0,function(value){config.geodata=config.geodata||{};config.geodata.intervalHours=Number(value);changed();},'number'),'0 — default (24 hours); 1 to 168 — custom interval.'),
    field('Geosite URL',siteInput),
    field('GeoIP URL',ipInput),
    button('Update databases',function(){return task(function(){return checked(api.updategeo(config.geodata||{})).then(function(value){geoCatalogue=value;renderGeoSettings(value);paintActionCompatibility();if(validationAttempted)paintRuleErrors();});});})
   ].filter(Boolean);
   domReplace(geoSettingsBox,children);
  }
  var probePresets = [
   ['https://connectivitycheck.gstatic.com/generate_204', 'Connectivity check (gstatic 204 — default)'],
   ['https://www.cloudflare.com/cdn-cgi/trace', 'Cloudflare trace (200)'],
   ['https://aistudio.google.com/', 'Google AI Studio'],
   ['https://gemini.google.com/', 'Gemini'],
   ['https://chatgpt.com/', 'OpenAI (ChatGPT)']
  ];
  function isRegionSensitiveRule(rule) {
   var conditions = ruleMatchers(rule);
   var setRe = /:(?:google(?:-gemini)?|openai|anthropic|ai|gemini|chatgpt|claude|netflix|spotify|disney|hulu|primevideo|youtube)(?:@|$)/i;
   if (conditions.sets && (rule.sets || []).some(function(s) { return setRe.test(s); })) return true;
   var domRe = /(?:^|\.)(?:googleapis\.com|google\.com|gemini\.google\.com|aistudio\.google\.com|antigravity\.google|openai\.com|chatgpt\.com|anthropic\.com|claude\.ai|netflix\.com|spotify\.com)$/i;
   return !!(conditions.domains && (rule.domains || []).some(function(d) { return domRe.test(d); }));
  }
  function ruleMatchers(rule) {
   var state=ruleView(rule);
   if(!state.matchers) {
    var existing=rule.conditions;
    state.matchers=existing||{};
    var hasTransport=!!(rule.network||(rule.ports&&rule.ports.length)||(rule.action==='zapret'&&rule.zapretL7&&rule.zapretL7.length));
    if(!existing) {
     ['domains','ips','sets','lists'].forEach(function(key){state.matchers[key]=!!(rule[key]||[]).length;});
     state.matchers.transport=hasTransport;
    } else if(typeof state.matchers.transport!=='boolean') {
     state.matchers.transport=hasTransport;
    }
    rule.conditions=state.matchers;
   }
   return state.matchers;
  }
  function matcherSwitches(rule,index) {
   var enabled=ruleMatchers(rule);
   return field('Condition',E('div',{'class':'nk-matcher-switches'},[['domains','Domains'],['ips','IP / CIDR'],['sets','Sets'],['lists','Lists'],['transport','Transport']].map(function(item){
    var key=item[0],id='nk-matcher-'+index+'-'+key;
    return E('button',{type:'button',id:id,'class':'cbi-button '+(enabled[key]?'cbi-button-action is-active':'cbi-button-neutral')+' nk-action nk-matcher-switch',
     'data-matcher-key':key,disabled:matcherReason(rule,key)?'':null,title:matcherReason(rule,key),'aria-pressed':String(!!enabled[key]),'aria-controls':'nk-matcher-field-'+index+'-'+key,
     click:function(){
      enabled[key]=!enabled[key];rule.conditions=enabled;
      changed();rules();
      var control=ruleBox.querySelector('#'+id);if(control)control.focus({preventScroll:true});
     }
    },[item[1]]);
   })));
  }

  function matcherField(rule,index,key,control) {
   control.id='nk-matcher-field-'+index+'-'+key;control.hidden=!ruleMatchers(rule)[key];return control;
  }
  function portsEditor(rule) {
   var editor=input((rule.ports||[]).join(', '),function(value){
    var list=value.split(/[\s,]+/).filter(Boolean);
    if(list.length)rule.ports=list;else delete rule.ports;
    changed();
   });
   editor.setAttribute('placeholder','443, 19294-19344, 50000-65535');
   editor.addEventListener('blur',function(){
    var list=editor.value.split(/[\s,]+/).filter(Boolean);
    var seen={},norm=[];
    list.forEach(function(p){if(!seen[p]){seen[p]=true;norm.push(p);}});
    if(norm.length)rule.ports=norm;else delete rule.ports;
    editor.value=norm.join(', ');
   });
   return editor;
  }
  function zapretL7Editor(rule,index) {
   var selected=rule.zapretL7||[];
   return E('div',{'class':'nk-l7-chips'},zapretL7Protocols.map(function(proto){
    var active=selected.indexOf(proto)>=0;
    var tip=zapretL7Domainless[proto]
     ? proto+': domainless raw-IP L7 (inspects unmatched UDP traffic after VPN/block/direct rules when no IP/CIDR is set)'
     : proto+': domain-bearing L7 (carries Host/SNI)';
    return E('button',{type:'button','class':'cbi-button '+(active?'cbi-button-action is-active':'cbi-button-neutral')+' nk-action nk-l7-chip',
     'data-l7-proto':proto,'aria-pressed':String(active),title:tip,
     click:function(){
      var cur=(rule.zapretL7||[]).slice(),idx=cur.indexOf(proto);
      if(idx>=0)cur.splice(idx,1);else cur.push(proto);
      if(cur.length)rule.zapretL7=cur;else delete rule.zapretL7;
      changed();rules();
      var btn=ruleBox.querySelector('[data-rule-index="'+index+'"] [data-l7-proto="'+proto+'"]');
      if(btn)btn.focus({preventScroll:true});
     }},[proto]);
   }));
  }
  function domainEditor(rule) {
   var editor = area((rule.domains || []).join('\n'),function(value) {rule.domains=words(value);changed();},3);
   function normalize() {var previous=JSON.stringify(rule.domains||[]);rule.domains=words(editor.value);editor.value=rule.domains.join('\n');if(previous!==JSON.stringify(rule.domains))changed();}
   editor.addEventListener('blur',normalize);
   editor.addEventListener('paste',function(){setTimeout(normalize,0);});
   return editor;
  }
  function rules() {
   domReplace(ruleBox, config.rules.map(function(r, i) {
    var chosen = serversForRule(r), state = ruleView(r);
    function focusName() {
     var editor = ruleBox.querySelector('[data-rule-index="' + i + '"] .nk-rule-name');
     if (editor) { editor.focus(); editor.select(); }
    }
    function editName() { if(busy)return;state.editing = true; state.draft = r.name || ''; rules(); focusName(); }
    function nameLabel() { return E('span', { 'class':'nk-rule-title', title:ruleName(r,i), dblclick:editName }, [ruleName(r,i)]); }
    function renameButton() { return E('button', { type:'button', 'class':'cbi-button cbi-button-neutral nk-action nk-rule-rename', title:'Rename',
     'aria-label':'Rename ' + ruleName(r,i), click:editName }, [picker.icon('pencil')]); }
    function finishName(commit, focus) {
     if (!state.editing) return;
     state.editing = false;
     if (commit && (r.name || '') !== state.draft.trim()) { r.name = state.draft.trim(); changed(); renderPool(); }
     // Replace only the editor: rerendering the whole rule on blur would
     // remove the button the user is about to click (save, collapse or delete).
     var section = ruleBox.querySelector('[data-rule-index="' + i + '"]');
     if (!section) return;
     var editor = section.querySelector('.nk-rule-name'), rename = renameButton();
     if (editor) editor.replaceWith(nameLabel());
     section.querySelector('.nk-rule-header-actions').prepend(rename);
     section.querySelector('.nk-rule-toggle').setAttribute('aria-label',(state.collapsed ? 'Expand ' : 'Collapse ') + ruleName(r,i));
     section.querySelector('.nk-rule-delete').setAttribute('aria-label','Delete ' + ruleName(r,i));
     lockControls();
     if (focus) rename.focus();
    }
    var name = state.editing ? E('input', { 'class':'cbi-input-text nk-rule-name', type:'text', value:state.draft,
     placeholder:'Rule ' + (i + 1), maxlength:'80', 'aria-label':'Rule name ' + (i + 1),
     input:function(ev) { state.draft = ev.target.value; }, blur:function() { finishName(true); },
     keydown:function(ev) { if (ev.key === 'Enter' || ev.key === 'Escape') { ev.preventDefault(); finishName(ev.key === 'Enter',true); } }
    }) : nameLabel();
    var listToggle=chosen.length>1?E('button',{type:'button','class':'cbi-button cbi-button-neutral nk-action nk-server-list-toggle',
     'aria-label':state.serversCollapsed?'Expand server list':'Collapse server list',title:state.serversCollapsed?'Expand server list':'Collapse server list',
     'aria-expanded':String(!state.serversCollapsed),'aria-controls':'nk-rule-servers-'+i,
     click:function(ev){state.serversCollapsed=!state.serversCollapsed;rememberRuleViews();updateServerVisibility(r);
      var label=state.serversCollapsed?'Expand server list':'Collapse server list';ev.currentTarget.setAttribute('aria-label',label);ev.currentTarget.title=label;ev.currentTarget.setAttribute('aria-expanded',String(!state.serversCollapsed));
      ev.currentTarget.replaceChildren(picker.icon(state.serversCollapsed?'chevron-down':'chevron-up'));
     }},[picker.icon(state.serversCollapsed?'chevron-down':'chevron-up')]):'';
    var serversCollapsed = chosen.length > 1 && state.serversCollapsed;
    var drop = r.action === 'proxy' && chosen.length ? E('div', { 'class': 'nk-dropzone nk-rule-server-list', 'data-rule-drop': String(i) }, [
     listToggle, E('ol', { 'class':'nk-rule-servers',id:'nk-rule-servers-'+i,'data-collapsed':String(serversCollapsed) }, chosen.map(function(server, memberIndex) {
      return E('li', {hidden:serversCollapsed&&memberIndex!==preferredServerIndex(r)?'':null}, [E('span',{'class':'nk-server-position','aria-label':serversCollapsed?'Server '+(memberIndex+1)+' of '+chosen.length:'Order '+(memberIndex+1)},[serversCollapsed?(memberIndex+1)+' of '+chosen.length:String(memberIndex+1)]),picker.card(server, { emojiStyle:config.picker.emojiStyle, draggable:!!server.id, onDragEnd:clearDropState,
       hideSource:true, trailing:probeBadge(r,server.id), isBusy:function() {return busy;},
       controls:chosen.length>1?[
        E('button', {type:'button','class':'cbi-button cbi-button-neutral nk-move-server','data-move-server':'up',disabled:memberIndex===0 ? '' : null,'aria-label':'Move up server ' + (memberIndex+1),click:function(ev){moveServer(i,memberIndex,memberIndex-1,ev.currentTarget);}}, [picker.icon('arrow-up')]),
        E('button', {type:'button','class':'cbi-button cbi-button-neutral nk-move-server','data-move-server':'down',disabled:memberIndex===chosen.length-1 ? '' : null,'aria-label':'Move down server ' + (memberIndex+1),click:function(ev){moveServer(i,memberIndex,memberIndex+1,ev.currentTarget);}}, [picker.icon('arrow-down')])
       ]:[],
       footer:E('div',{'class':'nk-assigned-footer'},[
        E('small',{'class':'nk-source'},[sourceTitle(server.source)]),
        server.id?E('button',{type:'button','class':'cbi-button cbi-button-neutral nk-server-exit','aria-label':'Check exit IP or test URL for '+(server.name||server.tag||'server'),title:'Check exit / Test URL',click:function(){openExitCheckModal([server],'Check exit · '+(server.name||server.tag||'Server'));}},[picker.icon('globe')]):'',
        E('button',{type:'button','class':'cbi-button cbi-button-neutral nk-unlink','aria-label':'Remove server from rule',title:'Remove from rule',click:function(){removeServer(i,memberIndex);}},[picker.icon('x')])
       ].filter(Boolean)),
       onReorder:function(id,target) { if (!busy) reorderServer(i,id,target); } })
      ]);
     }))
    ]) : '';
    var selection = chosen.length>1 ? field('Server selection', select((r.selection || {}).mode || 'priority', [
     ['priority','By availability: 1 → last'],['ping','Ping test'],['url','URL test']
    ],function(value){r.selection=r.selection||{};r.selection.mode=value;if(value==='url'&&!r.selection.url)r.selection.url='https://connectivitycheck.gstatic.com/generate_204';changed();rules();checkRule(r);}),
     'First available (switches down after 2 failed checks) or fastest server. For geo-restricted services, use priority order with supported regions or URL test.') : '';
    var pingHint = chosen.length>1 && ((r.selection || {}).mode === 'ping') && isRegionSensitiveRule(r)
     ? E('p',{'class':'cbi-value-description nk-probe-hint'},['Hint: Ping test selects the lowest-latency exit regardless of region. For region-sensitive sets or services, consider priority order (with supported exit regions only) or URL test with a custom region-aware check URL.'])
     : '';
    var testURL = '';
    var probePresetRow = '';
    if (chosen.length>1 && r.selection && r.selection.mode==='url') {
     var curURL = r.selection.url || '';
     var urlInput = input(curURL,function(value){r.selection.url=value;changed();checkRule(r,600);if(presetSel){var matched=probePresets.find(function(p){return p[0]===value.trim();});presetSel.value=matched?matched[0]:'';}},'url');
     var presetSel = select(probePresets.some(function(p){return p[0]===curURL;})?curURL:'',
      probePresets.concat([['','Custom URL']]),
      function(value){if(!value)return;r.selection.url=value;urlInput.value=value;changed();checkRule(r,200);});
     probePresetRow = field('Check URL preset', presetSel, 'Optional preset URL. The default connectivity check (gstatic 204) verifies reachability only, not exit region.');
     testURL = field('Check URL', urlInput, 'Must return HTTP 2xx without redirect; use a region-aware endpoint to exclude geo-blocked exits.');
    }
    var addServer = E('button', { type:'button', 'class':'cbi-button cbi-button-neutral nk-action', 'data-choose-rule':String(i),
     click:function() { chooseRule(i); } }, [picker.icon('server'), chosen.length ? 'Add server' : 'Select server']);
    var checkExitBtn=E('button',{type:'button','class':'cbi-button cbi-button-neutral nk-action nk-exit-check',
     title:'Check exit IP, country, or test a URL through these servers',
     disabled:!chosen.length?'':null,
     click:function(){if(!busy&&chosen.length)openExitCheckModal(chosen,'Check exit · '+ruleName(r,i));}},[picker.icon('globe'),'Check exit']);
    var refreshServers=E('button',{type:'button','class':'cbi-button cbi-button-neutral nk-action nk-server-refresh',
     'aria-label':'Refresh server checks',title:'Refresh server checks','aria-busy':String(!!(state.probe&&state.probe.pending)),
     disabled:!chosen.length||state.probe&&state.probe.pending?'':null,
     click:function(){if(!busy&&chosen.length&&!(state.probe&&state.probe.pending))checkRule(r);}},[picker.icon('refresh-cw')]);
    var serverButtons=E('div',{'class':'nk-server-buttons'},[addServer,checkExitBtn,refreshServers]);
    var serverToolbar = '';
    if (r.action === 'proxy') {
     if (selection) {
      selection.classList.add('nk-server-toolbar');
      selection.querySelector('.cbi-value-field').append(serverButtons);
      serverToolbar = selection;
     } else serverToolbar = E('div', { 'class':'nk-server-toolbar nk-server-toolbar-single' }, [serverButtons]);
    }
    var transportBox = matcherField(r,i,'transport',E('div',{'class':'nk-transport-fields'},[
     field('Network', select(r.network||'', [['','Any (TCP + UDP)'],['tcp','TCP only'],['udp','UDP only'],['tcp,udp','TCP + UDP']], function(value){
      if(value)r.network=value;else delete r.network;
      changed();paintActionCompatibility();
     }), 'Optional L4 protocol filter combined with AND against destination matchers (domains/IPs/sets/lists). Also restricts scope of domainless Zapret L7 fallback.'),
     field('Ports', portsEditor(r), 'Optional port or range list (comma/space separated, e.g. 443, 19294-19344, 50000-65535). Also restricts scope of domainless Zapret L7 fallback.'),
     r.action==='zapret' ? field('Zapret L7 protocols', zapretL7Editor(r,i), 'Active only for the Zapret action. Selected protocols emit top-priority nfqws --filter-l7 profiles without hostlist/ipset. Enabling domainless L7 (discord, stun, wireguard, dht, unknown) without IP/CIDR automatically inspects unmatched UDP voice/media traffic after all VPN, block, and direct rules (before default "direct"), without breaking VPN or TCP/domain rules. Use Network/Ports to restrict scope; when default action is "block", explicit destination IPs or IP sets/lists are required.') : ''
    ].filter(Boolean)));

    return E('section', { 'class': 'cbi-section nk-rule', 'data-rule-index': String(i),
     dragover: function(ev) { if (!busy) { picker.allowDrop(ev); if (ev.defaultPrevented) ev.currentTarget.classList.add('is-over'); } },
     dragleave: function(ev) { if (!ev.currentTarget.contains(ev.relatedTarget)) ev.currentTarget.classList.remove('is-over'); },
     drop: function(ev) {
      var id = picker.readDrag(ev); ev.currentTarget.classList.remove('is-over');
      if (id) { ev.preventDefault(); ev.stopPropagation(); assignServer(id, i); clearDropState(); }
     }
    }, [
     E('div', { 'class': 'nk-rule-head' }, [
      E('div', { 'class':'nk-rule-heading' }, [
       E('button', { type:'button', 'class':'cbi-button cbi-button-neutral nk-action nk-rule-toggle',
        'aria-label':(state.collapsed ? 'Expand ' : 'Collapse ') + ruleName(r,i), 'aria-expanded':String(!state.collapsed), 'aria-controls':'nk-rule-body-' + i,
        click:function(ev) { state.collapsed = !state.collapsed; ev.currentTarget.setAttribute('aria-expanded',String(!state.collapsed));
         ev.currentTarget.setAttribute('aria-label',(state.collapsed ? 'Expand ' : 'Collapse ') + ruleName(r,i));
         ev.currentTarget.replaceChildren(picker.icon(state.collapsed ? 'chevron-right' : 'chevron-down'));
         ruleBox.querySelector('#nk-rule-body-' + i).hidden = state.collapsed; rememberRuleViews();
        }
       }, [picker.icon(state.collapsed ? 'chevron-right' : 'chevron-down')]), name
      ]),
      E('div', { 'class':'nk-rule-header-actions' }, [state.editing ? '' : renameButton(),
	  E('button',{type:'button','class':'cbi-button cbi-button-neutral nk-action','data-move-rule':'up',disabled:i===0?'':null,'aria-label':'Move up rule '+(i+1),click:function(ev){moveRule(i,i-1,ev.currentTarget);}},[picker.icon('arrow-up')]),
	  E('button',{type:'button','class':'cbi-button cbi-button-neutral nk-action','data-move-rule':'down',disabled:i===config.rules.length-1?'':null,'aria-label':'Move down rule '+(i+1),click:function(ev){moveRule(i,i+1,ev.currentTarget);}},[picker.icon('arrow-down')]),
      E('button', { type:'button', 'class':'cbi-button cbi-button-neutral nk-action nk-rule-delete', title:'Delete rule', 'aria-label':'Delete ' + ruleName(r,i), click:function() {
       confirmDelete('Delete rule "' + ruleName(r,i) + '"?',function() {
        config.rules.splice(i,1); if (selectedRule === i) selectedRule = -1; else if (selectedRule > i) selectedRule--;
        rememberRuleViews(); changed(); rules(); renderPool();
       });
      } }, [picker.icon('trash-2')])])
     ]),
     E('div', { 'class':'nk-rule-body', id:'nk-rule-body-' + i, hidden:state.collapsed ? '' : null }, [
     matcherSwitches(r,i),
     matcherField(r,i,'domains',field('Domains', domainEditor(r), 'Domains or links, one per line. All nested subdomains (sub, sub.sub, etc.) are included automatically; *.example.com, .example.com, and domain:example.com normalize to example.com.')),
     matcherField(r,i,'ips',field('IP / CIDR',ipEditor(r))),matcherField(r,i,'sets',geoRuleField(r)),matcherField(r,i,'lists',listRuleField(r)),transportBox,
     field('Action', E('div', { 'class': 'nk-rule-actions' }, [['direct', 'Direct'], ['zapret', 'Zapret'], ['proxy', 'VPN'], ['block', 'Block']].map(function(action) {
      var control = E('button', { type: 'button', 'data-rule-action':action[0],disabled:actionReason(r,action[0])?'':null,title:actionReason(r,action[0]), 'class': 'cbi-button ' + (r.action === action[0] ? 'cbi-button-action' : 'cbi-button-neutral') + ' nk-action' + (r.action === action[0] ? ' is-active' : ''),
       'aria-pressed': r.action === action[0] ? 'true' : 'false', click: function() {
        r.action = action[0];
        if(r.action!=='proxy') {if(selectedRule===i)selectedRule=-1;clearTimeout(state.probeTimer);probeQueue=probeQueue.filter(function(rule){return rule!==r;});if(state.probe)state.probe.pending=false;}
        changed(); rules(); renderPool();if(r.action==='proxy'&&ruleRefs(r).length)checkRule(r);
       } }, [picker.icon({ direct: 'arrow-right', zapret: 'shield', proxy: 'server', block: 'shield-ban' }[action[0]]), action[1]]);
      return action[0] !== 'zapret' ? control : E('span',{'class':'nk-zapret-action'},[control,
       E('details',{'class':'nk-action-help',hidden:!actionReason(r,'zapret')?'':null,
        focusout:function(){setTimeout(paintActionCompatibility,0);}},[
        E('summary',{'aria-label':'Why Zapret is unavailable','aria-describedby':'nk-zapret-help-'+i},['?']),
        E('p',{},[actionReason(r,'zapret')])
       ]),E('span',{id:'nk-zapret-help-'+i,hidden:''},[actionReason(r,'zapret')])]);
     }))),
     E('p',{'class':'nk-action-reason',id:'nk-action-reason-'+i,hidden:!actionNotice(r)?'':null},[actionNotice(r)]),
     serverToolbar, pingHint, probePresetRow, testURL, drop
     ].filter(Boolean))
    ]);
   }));
   paintActionCompatibility();if(validationAttempted)paintRuleErrors();
  }
  var nodeEditor = area(nodesText, function(v) { nodesText = v; changed(); }, 12);
  function moveRule(from,to,control) {
	 if(busy||to<0||to>=config.rules.length)return;
	 control = document.activeElement === control ? control : null;
	 var selected=config.rules[selectedRule],item=config.rules.splice(from,1)[0];
	 config.rules.splice(to,0,item);selectedRule=config.rules.indexOf(selected);
	 rememberRuleViews();changed();rules();renderPool();
	 restoreActionFocus(control,ruleBox.querySelector('[data-rule-index="'+to+'"]'),'[data-move-rule="'+(to<from?'up':'down')+'"]:not(:disabled)','[data-move-rule]:not(:disabled)');
	}
  var importText = '';
  var importEditor = area('', function(v) { importText = v; }, 5);
  var poolSearch = input('', function(v) { poolQuery = v; renderPool(); }, 'search');
  poolSearch.setAttribute('class', 'cbi-input-text nk-picker-search');
  poolSearch.setAttribute('placeholder', 'Server, protocol, transport…');
  poolSearch.setAttribute('aria-label', 'Search connections');
  var serverPool = E('aside', { 'class': 'cbi-section nk-picker', 'aria-label': 'Server picker' }, [
   E('div', { 'class': 'nk-picker-header' }, [
    E('div', { 'class':'nk-picker-title' }, [E('h3', {}, ['Connections']), help('Connections', 'Select a rule and add servers to it. Inside a rule, drag cards to reorder them. One server can be used in multiple rules. The counter shows server availability in subscriptions; internet reachability is checked automatically only for rules with multiple servers.')]),
    poolCount, E('button',{type:'button','class':'cbi-button cbi-button-neutral nk-action nk-server-refresh nk-pool-refresh',
     'aria-label':'Refresh connections',title:'Refresh connections','aria-busy':'false',click:function(ev){
      var control=ev.currentTarget;if(busy)return;control.setAttribute('aria-busy','true');
      return task(fetchNodes).finally(function(){control.setAttribute('aria-busy','false');});
     }},[picker.icon('refresh-cw')])]),
   poolTarget, E('div', { 'class': 'nk-search-field' }, [poolSearch]), poolFilters, poolList
  ]);
  importEditor.setAttribute('placeholder', 'JSON, node links, or base64');
  var tabs = [
   ['rules', 'Rules', [E('p',{'class':'nk-rule-priority'},['When conditions match, the first rule from the top applies.']),shadowingBox,E('div', { 'class': 'nk-workspace' }, [
    E('div', { 'class': 'nk-rule-list' }, [ruleBox, button('Add rule', function() {
     var rule = { domains: [], action: 'direct' };
     config.rules.push(rule); ruleView(rule).collapsed = false; selectedRule = config.rules.length - 1; changed(); rules(); renderPool();
    })]), serverPool
   ])]],
   ['sources', 'Subscriptions', [
    E('section', { 'class': 'cbi-section nk-source-entry' }, [
     field('Link or file', sourceInput, 'HTTPS link or path to JSON on the router starting with /. The subscription is added after pasting or Enter.'),
     sourceMessage,
     E('details', {}, [E('summary', {}, ['Options']),
      field('Send HWID', select('on', [['off', 'Disabled'], ['on', 'Enabled']], function(v) { sourceHWID = v === 'on'; }), 'For HTTPS subscriptions. Turn off before adding if the provider does not use HWID.'),
      field('HTTP headers', area(sourceHeaders, function(v) { sourceHeaders = v; }, 3), 'JSON with headers, e.g. User-Agent or Authorization.')
     ])
    ]), sourceBox
   ]],
   ['settings', 'Settings', [
    settingsSection('Device routing','Choose which home network devices the Nadkop rules apply to.',[
     settingField('Apply rules to the home network',select(config.transparent.enabled?'on':'off',[['off','Disabled'],['on','Enabled']],function(v){networkValue('enabled',v==='on');}), 'Before enabling, disable flow offloading in the OpenWrt firewall settings.'),
     settingField('Home network devices',deviceSelector('lan_devices',config.transparent.interfaces||[],true,function(v){networkValue('interfaces',v);}), 'Select the home network bridge, usually br-lan, plus the guest network if needed. Do not add the internet interface here.'),
     settingField('IPv6 traffic',select(config.transparent.ipv6?'on':'off',[['on','By Nadkop rules'],['off','Block']],function(v){networkValue('ipv6',v==='on');}), 'Blocking applies only to the selected devices and prevents bypassing the rules via IPv6.'),
     settingField('VPN leak protection (kill switch)',select(config.transparent.killSwitch!==false?'on':'off',[['on','Enabled'],['off','Disabled']],function(v){networkValue('killSwitch',v==='on');}), 'Drops forwarded marked and FakeDNS traffic if policy routing disappears, blocks unmapped FakeDNS addresses, rejects external DoT/DoQ (port 853) unless bypassed, and blocks SVCB/HTTPS DNS queries.'),
     settingField('Block public DoH resolvers',select(config.transparent.blockEncryptedDNS?'on':'off',[['off','Disabled'],['on','Enabled']],function(v){networkValue('blockEncryptedDNS',v==='on');}), 'Optional (off by default, never forced by kill switch). Blocks well-known public DoH/DoT resolver domains and IPs so clients fall back to router DNS. May break clients using strict Secure DNS without fallback.'),
     settingField('If no rule matches',select(config.default||'direct',[['direct','Direct'],['block','Block']],function(v){config.default=v;changed();}), 'What to do with connections that match no rule.'),
     E('details',{},[E('summary',{},['Exceptions']),
      settingField('Direct addresses',area((config.transparent.bypass||[]).join('\n'),function(v){networkValue('bypass',v.split(/[\s,]+/).filter(Boolean));},3), 'IPs or CIDR subnets, one per line. These addresses bypass the rules. Local and private networks are already excluded.')
     ])
    ]),
    settingsSection('Subscriptions','',[
     settingField('Update every, hours',input(config.updateIntervalHours||0,function(v){config.updateIntervalHours=Number(v);changed();},'number'), '0 — manually; 1 to 168 — automatically.')
    ]),
    settingsSection('Updates','Check for and install verified Nadkop releases over HTTPS. Configuration and subscriptions are preserved.',[
     updateBox,
     settingField('Automatic updates',select(config.updates.auto?'on':'off',[['off','Disabled'],['on','Enabled']],function(v){config.updates=config.updates||{};config.updates.auto=v==='on';changed();}), 'When enabled, the updater periodically checks for a newer release and installs it automatically after saving and applying.'),
     settingField('Check interval, hours',input(config.updates.intervalHours||0,function(v){config.updates=config.updates||{};config.updates.intervalHours=Number(v);changed();},'number'), '0 — default (24 hours); 1 to 168 — custom interval.'),
     E('details',{},[E('summary',{},['Update source']),
      settingField('Update server URL',input(config.updates.url||'',function(v){config.updates=config.updates||{};config.updates.url=v;changed();},'url'), 'Optional HTTPS mirror URL hosting latest.json or get-nadkop.sh. Leave empty for the default GitHub Pages mirror.')
     ])
    ]),
    settingsSection('Zapret','Used only in rules with the "Zapret" action.',[
     settingField('Internet uplink device',deviceSelector('wan_device',config.wanInterface||'',false,function(v){config.wanInterface=v;changed();paintActionCompatibility();}), 'Select the WAN device the router uses to reach the internet.'),
     settingField('Zapret strategy',zapretEditor, 'nfqws parameters for your provider: one argument per line.'),
     settingField('Zapret UDP strategy (L4/L7)',zapretUDPEditor, 'Optional override for L4/L7 UDP nfqws profiles (default: --dpi-desync=fake and --dpi-desync-repeats=6). TCP-only flags like multidisorder, badseq, and md5sig are rejected.'),
     tuneBox
    ]),
    settingsSection('Remote lists','Reusable HTTPS plain-text (.txt) lists of domains or IP/CIDR entries. Save changes before clicking Update lists. Up to 16 lists, 2 MiB and 50,000 entries each.',[listSettingsBox]),
    E('details',{'class':'nk-settings-section'},[E('summary',{},['Routing databases']),geoSettingsBox]),
    E('details',{'class':'nk-settings-section nk-network-advanced'},[E('summary',{},['Advanced']),
     E('p',{},['You usually do not need to change these. Internal ports are used on the router; they do not need to be opened to the internet.']),
     settingField('Internal Xray port',input(config.transparent.port||12345,function(v){networkValue('port',Number(v));},'number'), 'Nadkop forwards TCP/UDP traffic of the selected devices here. 12345 by default. Change it if another service occupies the port.'),
     settingField('Internal DNS port',input(config.transparent.dnsPort||1053,function(v){networkValue('dnsPort',Number(v));},'number'), 'Nadkop directs DNS queries of the selected devices here. 1053 by default. Nothing needs to change on clients.'),
     settingField('DNS for regular queries',input(config.transparent.dnsUpstream||'127.0.0.1',function(v){networkValue('dnsUpstream',v);}), 'IP of the DNS server used to resolve real site addresses. 127.0.0.1 is the DNS service of the router itself.'),
     settingField('Encrypted DNS upstream URL',dnsUpstreamEditor(), 'Choose an encrypted DoH/DoT preset or enter a custom literal-IP URL (https+local://<IP>[:port][/path] or tls+local://<IP>[:port]). Click Test DNS to verify reachability from the router before saving.'),
     settingField('Local SOCKS port',input(config.socksPort||1080,function(v){config.socksPort=Number(v);changed();},'number'), 'Extra proxy for programs on the router itself: 127.0.0.1:1080 by default. No need to configure it on home network devices.')
    ]),
    E('details',{'class':'nk-settings-section'},[E('summary',{},['Appearance']),
     settingField('Emoji',select(config.picker.emojiStyle||'apple',[['apple','Apple'],['system','System']],function(v){config.picker.emojiStyle=v;changed();rules();renderPool();}), 'Apple is loaded from a CDN; flags are bundled. Colors and styling follow the LuCI theme.')
    ])
   ]],
   ['nodes', 'Import', [
    field('Data', importEditor, 'Import replaces the local list after saving. Add a link subscription on the "Subscriptions" tab.'), button('Import', function() { return task(function() {
     var content = importText.trim();
     if (!content) throw new Error('First paste a subscription link or contents into the field above this button.');
     if (/^https?:\/\//i.test(content) || content.charAt(0) === '/') {
      return insertSource(content).then(function() { importText = ''; importEditor.value = ''; });
     }
     return checked(api.import(content)).then(function(r) {
      nodesText = JSON.stringify(r.nodes, null, 2); nodeEditor.value = nodesText;
      importText = ''; importEditor.value = '';
      if (!config.sources.some(function(s) { return s.file === '/etc/nadkop/nodes.json'; })) {
       var name = 'local'; while (config.sources.some(function(s) { return s.name === name; })) name += '_';
       config.sources.push({ name: name, file: '/etc/nadkop/nodes.json', _headers: '{}' }); sources();
      }
      changed();
     });
    }); }),

    E('details', {}, [E('summary', {}, ['Local nodes']),
     field('JSON', nodeEditor, 'Contains access parameters. Changes apply after saving.')])
   ]],
   ['diagnostics', 'Diagnostics', [
    E('h3', {}, ['Status']), runtimeBox,
    E('div', { 'class': 'nk-counters-head' }, [
     E('h3', {}, ['Live traffic counters']),
     button('Refresh', function() { return refresh(); })
    ]), countersBox,
    E('h3', {}, ['Test route']), traceSection,
    E('h3', {}, ['Saved configuration']),
    E('div', { 'class': 'nk-toolbar' }, [button('Check', function() { return diagnose().then(refresh); })]), diagnosticBox,
    E('h3', {}, ['Service']), serviceControls, serviceInfo
   ]]
  ];
  var tabbar = E('ul', { 'class': 'cbi-tabmenu', role: 'tablist', 'aria-label': 'Nadkop sections' });
  var panes = E('div');
  tabs.forEach(function(t, i) {
   var pane = E('div', { id: 'nadkop-' + t[0], 'class': 'cbi-section', role: 'tabpanel',
    'aria-labelledby': 'nadkop-tab-' + t[0] }, t[2]);
   pane.hidden = !!i; panes.appendChild(pane);
   var link = E('a', { id: 'nadkop-tab-' + t[0], href: '#nadkop-' + t[0], role: 'tab',
    'aria-controls': pane.id, 'aria-selected': i ? 'false' : 'true', tabindex:i?-1:0,
    keydown:function(ev) {
     var links=Array.from(tabbar.querySelectorAll('[role=tab]')),current=links.indexOf(ev.currentTarget),next=current;
     if(ev.key==='ArrowRight')next=(current+1)%links.length;
     else if(ev.key==='ArrowLeft')next=(current+links.length-1)%links.length;
     else if(ev.key==='Home')next=0;
     else if(ev.key==='End')next=links.length-1;
     else return;
     ev.preventDefault();links[next].click();links[next].focus();
    }, click: function(ev) {
     ev.preventDefault();
     Array.prototype.forEach.call(panes.children, function(p) { p.hidden = p !== pane; });
     Array.prototype.forEach.call(tabbar.children, function(item) {
      var active = item === li; item.className = active ? 'cbi-tab' : 'cbi-tab-disabled';
      item.firstChild.setAttribute('aria-selected', active ? 'true' : 'false');
      item.firstChild.tabIndex=active?0:-1;
     });
    } }, [t[1]]);
   var li = E('li', { 'class': i ? 'cbi-tab-disabled' : 'cbi-tab', role: 'presentation' }, [link]);
   tabbar.appendChild(li);
  });
  var root = E('div', { 'class': 'cbi-map nk-app' }, [
   E('link', { rel: 'stylesheet', href: L.resource('nadkop/picker.css') + '?v=0.6.0-r1' }),
   E('div', { 'class': 'nk-heading' }, [E('h2', {}, ['Nadkop']), statusBox]),
   tabbar, panes,
   E('div', { 'class': 'cbi-page-actions' }, [dirty, resetButton, button('Save', function() { return save(false); }),
    button('Save and apply', function() { return save(true); }, true)])
  ]);
  sources(); rules(); renderPoolFilters(); renderPool(); status(data[1]);
  renderGeoSettings({message:"Databases not loaded yet"});
  renderListSettings();
  setTimeout(function(){if(root.isConnected)loadGeoCatalogue().then(renderGeoSettings).catch(function(){});},0);
  function pollStatus() { if (root.isConnected && !busy) return refresh().catch(function() {}); }
  function pollTune() {if(!root.isConnected||tunePending)return;if(!tuneBox.offsetParent&&!tuneActive())return;return refreshTune();}
  function pollUpdate() {if(!root.isConnected||updatePending)return;if(!updateBox.offsetParent&&!updateActive())return;return refreshUpdate();}
  poll.add(pollStatus, 5);
  poll.add(pollTune, 2);
  poll.add(pollUpdate, 3);
  setTimeout(function(){if(root.isConnected){scheduleShadowCheck(true);refreshTune();refreshUpdate();}},0);
  return root;
 }
});
