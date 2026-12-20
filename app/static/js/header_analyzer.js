/* Email header analyzer page. */
(function () {
  'use strict';
  const PG = window.PG;
  const $ = function (id) { return document.getElementById(id); };
  let samples = null;

  function addressText(a) {
    if (!a) return 'Not present';
    return (a.display_name ? a.display_name + ' ' : '') + '<' + (a.address || '?') + '>';
  }

  function renderResult(r) {
    $('h-risk').className = 'risk-badge ' + PG.riskClass(r.risk_level);
    $('h-level').textContent = r.risk_level + ' risk';
    $('h-score').textContent = 'Score ' + r.risk_score + '/100';
    $('h-summary').textContent = r.summary;
    $('h-parse-info').textContent = 'Parsed ' + r.parsed_header_count + ' header(s)' +
      (r.unparsed_lines ? '; skipped ' + r.unparsed_lines + ' line(s) that were not valid headers.' : '.');

    const f = r.fields;
    const fields = $('h-fields');
    PG.clear(fields);
    [
      ['From', addressText(f.from)], ['Reply-To', f.reply_to ? addressText(f.reply_to) : 'Not present'],
      ['Return-Path', f.return_path ? addressText(f.return_path) : 'Not present'],
      ['Subject', f.subject || '—'], ['Date', f.date || '—'], ['Message-ID', f.message_id || '—'],
    ].forEach(function (pair) {
      fields.appendChild(PG.el('div', { className: 'kv' }, [
        PG.el('dt', { text: pair[0] }), PG.el('dd', { text: pair[1] }),
      ]));
    });

    const auth = $('h-auth');
    PG.clear(auth);
    ['spf', 'dkim', 'dmarc'].forEach(function (mech) {
      const a = r.authentication[mech];
      const status = a.result === 'pass' ? 'pass' : (a.result === 'fail' ? 'fail' : 'warn');
      auth.appendChild(PG.el('div', { className: 'auth-card auth-' + status }, [
        PG.el('span', { className: 'auth-name', text: mech.toUpperCase() }),
        PG.el('span', { className: 'auth-result', text: a.result }),
        PG.el('p', { text: a.explanation }),
      ]));
    });

    const list = $('h-findings');
    PG.clear(list);
    $('h-count').textContent = '(' + r.findings.length + ')';
    if (!r.findings.length) {
      list.appendChild(PG.el('li', { className: 'indicator none', text: 'No warning signs found in these headers.' }));
    }
    r.findings.forEach(function (fd) {
      list.appendChild(PG.el('li', { className: 'indicator sev-' + fd.severity }, [
        PG.el('div', { className: 'indicator-head' }, [
          PG.el('span', { className: 'sev-tag', text: fd.severity }),
          PG.el('strong', { text: fd.title }),
        ]),
        PG.el('p', { text: fd.explanation }),
      ]));
    });

    const route = $('h-route');
    PG.clear(route);
    if (!r.received.length) route.appendChild(PG.el('li', { className: 'muted', text: 'No Received headers found.' }));
    r.received.slice().reverse().forEach(function (hop) {
      route.appendChild(PG.el('li', {}, [
        PG.el('span', { className: 'hop-main', text: (hop.from || 'unknown') + ' → ' + (hop.by || 'unknown') }),
        PG.el('span', { className: 'hop-meta', text: (hop.ip ? 'IP ' + hop.ip + ' · ' : '') + (hop.time ? PG.formatDate(hop.time) : 'no timestamp') }),
      ]));
    });

    $('h-disclaimer').textContent = r.disclaimer;
    const section = $('header-result');
    section.hidden = false;
    section.focus();
  }

  async function analyze(event) {
    event.preventDefault();
    const value = $('header-input').value;
    const errorBox = $('header-error');
    PG.hideError(errorBox);
    if (!value.trim()) { PG.showError(errorBox, 'Please paste email headers to analyse.'); return; }
    if (value.length > 20000) { PG.showError(errorBox, 'Headers are too long (maximum 20,000 characters).'); return; }
    $('header-loading').hidden = false;
    $('header-submit').disabled = true;
    try {
      const result = await PG.api('/api/analyze/headers', { method: 'POST', body: { headers: value } });
      renderResult(result);
    } catch (err) {
      $('header-result').hidden = true;
      PG.showError(errorBox, err.message);
    } finally {
      $('header-loading').hidden = true;
      $('header-submit').disabled = false;
    }
  }

  async function loadSample(kind) {
    try {
      if (!samples) samples = (await PG.api('/api/header-samples')).samples;
      $('header-input').value = samples[kind] || '';
      PG.hideError($('header-error'));
    } catch (err) {
      PG.showError($('header-error'), err.message);
    }
  }

  $('header-form').addEventListener('submit', analyze);
  document.querySelectorAll('[data-sample]').forEach(function (btn) {
    btn.addEventListener('click', function () { loadSample(btn.getAttribute('data-sample')); });
  });
  $('header-clear').addEventListener('click', function () {
    $('header-input').value = '';
    $('header-result').hidden = true;
    PG.hideError($('header-error'));
  });
})();
