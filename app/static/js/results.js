/* Quiz results page. */
(function () {
  'use strict';
  const PG = window.PG;
  const $ = function (id) { return document.getElementById(id); };

  async function init() {
    try {
      const data = await PG.api('/api/results/latest');
      $('results-loading').hidden = true;
      if (!data.available) { $('no-results').hidden = false; return; }
      const s = data.summary;
      $('res-percent').textContent = s.percentage + '%';
      $('score-ring').className = 'score-ring cat-' + s.category.label.toLowerCase().replace(/\s+/g, '-');
      $('score-ring').style.setProperty('--pct', String(s.percentage));
      $('res-name').textContent = data.display_name ? 'Results for ' + data.display_name : 'Your results';
      $('res-category').textContent = s.category.label;
      $('res-message').textContent = s.category.message;
      $('res-points').textContent = s.points + ' / ' + s.max_points;
      $('res-correct').textContent = s.correct;
      $('res-incorrect').textContent = s.incorrect;
      $('res-accuracy').textContent = s.percentage + '%';

      const missed = $('res-missed');
      PG.clear(missed);
      if (!s.missed.length) missed.appendChild(PG.el('li', { className: 'good', text: 'None – you identified every message correctly!' }));
      s.missed.forEach(function (m) {
        missed.appendChild(PG.el('li', {}, [
          PG.el('strong', { text: m.topic }),
          PG.el('span', { className: 'muted', text: ' — you said ' + m.your_answer + ', it was ' + m.correct_answer + '.' }),
        ]));
      });

      const recs = $('res-recs');
      PG.clear(recs);
      s.recommendations.forEach(function (t) { recs.appendChild(PG.el('li', { text: t })); });
      $('results').hidden = false;
    } catch (err) {
      $('results-loading').textContent = 'Could not load results: ' + err.message;
    }
  }
  init();
})();
