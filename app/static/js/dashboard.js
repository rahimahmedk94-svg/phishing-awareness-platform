/* Dashboard: current attempt progress + history. */
(function () {
  'use strict';
  const PG = window.PG;
  const $ = function (id) { return document.getElementById(id); };

  async function init() {
    try {
      const [state, history] = await Promise.all([PG.api('/api/quiz/state'), PG.api('/api/history')]);
      const rows = history.history;
      $('stat-attempts').textContent = rows.length;

      const latestDone = rows.find(function (r) { return r.completed_at; });
      if (latestDone) {
        $('stat-score').textContent = latestDone.correct * 10 + ' pts';
        $('stat-accuracy').textContent = latestDone.percentage + '%';
        const p = latestDone.percentage;
        $('stat-rating').textContent = p >= 90 ? 'Excellent' : p >= 75 ? 'Good' : p >= 50 ? 'Average' : 'Needs Improvement';
      }

      if (state.active && !state.completed) {
        const s = state.summary;
        PG.setProgress($('dash-progress'), $('dash-progress-bar'), s.progress_percent);
        $('dash-progress-text').textContent = s.answered + ' of ' + s.total_questions + ' scenarios answered · ' + s.points + ' points so far.';
        $('continue-btn').textContent = 'Continue attempt';
      } else {
        $('continue-btn').textContent = rows.length ? 'Start a new attempt' : 'Start your first attempt';
      }

      const body = $('history-body');
      PG.clear(body);
      if (!rows.length) {
        body.appendChild(PG.el('tr', {}, [PG.el('td', { text: 'No attempts yet.', attrs: { colspan: '6' }, className: 'muted' })]));
      }
      rows.forEach(function (r) {
        body.appendChild(PG.el('tr', {}, [
          PG.el('td', { text: r.attempt_id }),
          PG.el('td', { text: r.display_name || 'Anonymous' }),
          PG.el('td', { text: PG.formatDate(r.started_at) }),
          PG.el('td', {}, [PG.el('span', { className: 'pill ' + (r.completed_at ? 'pill-ok' : 'pill-wait'), text: r.completed_at ? 'Completed' : 'In progress' })]),
          PG.el('td', { text: r.correct + ' / ' + r.total }),
          PG.el('td', { text: r.completed_at ? r.percentage + '%' : '—' }),
        ]));
      });
    } catch (err) {
      $('dash-progress-text').textContent = 'Could not load dashboard: ' + err.message;
    }
  }
  init();
})();
