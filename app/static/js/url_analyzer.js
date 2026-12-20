/* URL analyzer page. */
(function () {
  'use strict';
  const PG = window.PG;
  const $ = function (id) { return document.getElementById(id); };

  function renderResult(r) {
    $('r-url').textContent = r.submitted_url;
    const badge = $('r-risk');
    badge.className = 'risk-badge ' + PG.riskClass(r.risk_level);
    $('r-level').textContent = r.risk_level + ' risk';
    $('r-score').textContent = 'Score ' + r.risk_score + '/100';
    $('r-summary').textContent = r.summary;

    const comps = $('r-components');
    PG.clear(comps);
    const labels = { scheme: 'Scheme', host: 'Host', registered_domain: 'Registered domain',
      port: 'Port', path: 'Path', query: 'Query' };
    Object.keys(labels).forEach(function (key) {
      if (!(key in r.components)) return;
      const value = r.components[key];
      comps.appendChild(PG.el('div', { className: 'kv' }, [
        PG.el('dt', { text: labels[key] }),
        PG.el('dd', { text: (value === null || value === '') ? '—' : value }),
      ]));
    });

    const list = $('r-indicators');
    PG.clear(list);
    $('r-count').textContent = '(' + r.indicators.length + ')';
    if (!r.indicators.length) {
      list.appendChild(PG.el('li', { className: 'indicator none', text: 'No warning signs detected by these checks.' }));
    }
    r.indicators.forEach(function (ind) {
      list.appendChild(PG.el('li', { className: 'indicator sev-' + ind.severity }, [
        PG.el('div', { className: 'indicator-head' }, [
          PG.el('span', { className: 'sev-tag', text: ind.severity }),
          PG.el('strong', { text: ind.title }),
        ]),
        PG.el('p', { text: ind.explanation }),
      ]));
    });

    const recs = $('r-recs');
    PG.clear(recs);
    r.recommendations.forEach(function (t) { recs.appendChild(PG.el('li', { text: t })); });
    $('r-disclaimer').textContent = r.disclaimer;

    const section = $('url-result');
    section.hidden = false;
    section.focus();
  }

  async function analyze(event) {
    if (event) event.preventDefault();
    const input = $('url-input');
    const value = input.value.trim();
    const errorBox = $('url-error');
    PG.hideError(errorBox);
    if (!value) { PG.showError(errorBox, 'Please enter a URL to analyse.'); return; }
    if (value.length > 2048) { PG.showError(errorBox, 'URL is too long (maximum 2048 characters).'); return; }

    $('url-loading').hidden = false;
    $('url-submit').disabled = true;
    try {
      const result = await PG.api('/api/analyze/url', { method: 'POST', body: { url: value } });
      renderResult(result);
    } catch (err) {
      $('url-result').hidden = true;
      PG.showError(errorBox, err.message);
    } finally {
      $('url-loading').hidden = true;
      $('url-submit').disabled = false;
    }
  }

  $('url-form').addEventListener('submit', analyze);
  document.querySelectorAll('#url-examples .chip').forEach(function (chip) {
    chip.addEventListener('click', function () {
      $('url-input').value = chip.getAttribute('data-url');
      analyze();
    });
  });
})();
