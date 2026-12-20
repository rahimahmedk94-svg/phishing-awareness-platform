/* Phishing simulator: shows scenarios, submits answers, renders feedback. */
(function () {
  'use strict';
  const PG = window.PG;
  const $ = function (id) { return document.getElementById(id); };

  const state = { scenarios: [], answered: {}, index: 0, busy: false };

  const panels = {
    start: $('start-panel'), quiz: $('quiz-panel'), done: $('done-panel'), loading: $('loading'),
  };

  function show(name) {
    Object.keys(panels).forEach(function (key) { panels[key].hidden = key !== name; });
  }

  function updateStatus(summary) {
    $('q-points').textContent = summary.points;
    $('q-correct').textContent = summary.correct;
    $('q-incorrect').textContent = summary.incorrect;
    PG.setProgress($('q-progress'), $('q-progress-bar'), summary.progress_percent);
  }

  function firstUnanswered() {
    for (let i = 0; i < state.scenarios.length; i += 1) {
      if (!state.answered[state.scenarios[i].id]) return i;
    }
    return -1;
  }

  function clearHighlights() {
    document.querySelectorAll('#message [data-part]').forEach(function (n) {
      n.classList.remove('flagged', 'verified');
    });
  }

  function renderScenario(i) {
    const s = state.scenarios[i];
    state.index = i;
    clearHighlights();
    $('q-counter').textContent = 'Scenario ' + (i + 1) + ' of ' + state.scenarios.length;
    $('msg-channel').textContent = s.channel === 'sms' ? 'SMS' : 'Email';
    $('msg-topic').textContent = '';
    $('msg-sender-name').textContent = s.sender_name;
    $('msg-sender-email').textContent = s.sender_email ? '<' + s.sender_email + '>' : '';
    $('row-reply-to').hidden = !s.reply_to;
    $('msg-reply-to').textContent = s.reply_to || '';
    $('msg-to').textContent = s.to;
    $('msg-subject').textContent = s.subject;
    $('msg-date').textContent = s.date;

    const body = $('msg-body');
    PG.clear(body);
    s.body.forEach(function (para) { body.appendChild(PG.el('p', { text: para })); });

    const links = $('msg-links');
    PG.clear(links);
    links.hidden = s.links.length === 0;
    s.links.forEach(function (link) {
      // Rendered as inert text: the visible label plus the real destination.
      links.appendChild(PG.el('div', { className: 'fake-link' }, [
        PG.el('span', { className: 'fake-link-text', text: link.text }),
        PG.el('span', { className: 'fake-link-target', text: 'Actual destination: ' + link.href }),
      ]));
    });

    const att = $('msg-attachments');
    PG.clear(att);
    att.hidden = s.attachments.length === 0;
    s.attachments.forEach(function (name) {
      att.appendChild(PG.el('span', { className: 'attachment', text: '📎 ' + name }));
    });

    $('feedback').hidden = true;
    $('answer-bar').hidden = false;
    PG.hideError($('answer-error'));
    setButtonsDisabled(false);
  }

  function setButtonsDisabled(disabled) {
    document.querySelectorAll('#answer-bar button').forEach(function (b) { b.disabled = disabled; });
  }

  function renderFeedback(result) {
    const scenario = state.scenarios[state.index];
    $('msg-topic').textContent = scenario.topic;
    const fb = $('feedback');
    fb.classList.toggle('correct', result.correct);
    fb.classList.toggle('incorrect', !result.correct);
    $('fb-title').textContent = result.correct ? '✔ Correct! +10 points' : '✘ Not quite';
    $('fb-verdict').textContent = 'This message is ' + (result.is_phishing ? 'PHISHING.' : 'LEGITIMATE.') +
      ' You answered: ' + result.choice + '.';
    $('fb-explanation').textContent = result.explanation;

    const list = $('fb-list');
    PG.clear(list);
    const items = result.is_phishing ? result.red_flags : result.good_signs;
    $('fb-list-title').textContent = result.is_phishing ? 'Red flags in this message' : 'Signs this message is genuine';
    items.forEach(function (text) {
      list.appendChild(PG.el('li', { className: result.is_phishing ? 'flag' : 'good', text: text }));
    });

    result.highlights.forEach(function (part) {
      document.querySelectorAll('#message [data-part="' + part + '"]').forEach(function (node) {
        node.classList.add(result.is_phishing ? 'flagged' : 'verified');
      });
    });

    $('answer-bar').hidden = true;
    fb.hidden = false;
    $('next-btn').textContent = firstUnanswered() === -1 ? 'Finish →' : 'Next scenario →';
    fb.focus();
    updateStatus(result.summary);
  }

  async function answer(choice) {
    if (state.busy) return;
    state.busy = true;
    setButtonsDisabled(true);
    const scenario = state.scenarios[state.index];
    try {
      const result = await PG.api('/api/quiz/answer', {
        method: 'POST', body: { scenario_id: scenario.id, choice: choice },
      });
      state.answered[scenario.id] = result;
      renderFeedback(result);
    } catch (err) {
      PG.showError($('answer-error'), err.message);
      setButtonsDisabled(false);
    } finally {
      state.busy = false;
    }
  }

  function next() {
    const i = firstUnanswered();
    if (i === -1) {
      show('done');
      return;
    }
    renderScenario(i);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  async function startAttempt(event) {
    event.preventDefault();
    const input = $('display-name');
    const name = input.value.trim();
    PG.hideError($('start-error'));
    if (name && !/^[A-Za-z0-9 _.\-]{1,30}$/.test(name)) {
      PG.showError($('start-error'), 'Use only letters, numbers, spaces, dots, dashes and underscores (max 30).');
      return;
    }
    try {
      await PG.api('/api/quiz/start', { method: 'POST', body: { display_name: name } });
      state.answered = {};
      show('quiz');
      updateStatus({ points: 0, correct: 0, incorrect: 0, progress_percent: 0 });
      renderScenario(0);
    } catch (err) {
      PG.showError($('start-error'), err.message);
    }
  }

  async function finish() {
    PG.hideError($('finish-error'));
    try {
      await PG.api('/api/quiz/finish', { method: 'POST', body: {} });
      window.location.assign('/results');
    } catch (err) {
      PG.showError($('finish-error'), err.message);
    }
  }

  async function init() {
    document.querySelectorAll('#answer-bar button').forEach(function (btn) {
      btn.addEventListener('click', function () { answer(btn.getAttribute('data-choice')); });
    });
    $('next-btn').addEventListener('click', next);
    $('start-form').addEventListener('submit', startAttempt);
    $('finish-btn').addEventListener('click', finish);

    try {
      const data = await PG.api('/api/scenarios');
      state.scenarios = data.scenarios;
      const forceNew = new URLSearchParams(window.location.search).has('new');
      const quiz = await PG.api('/api/quiz/state');
      if (!quiz.active || quiz.completed || forceNew) {
        show('start');
        return;
      }
      quiz.answers.forEach(function (a) { state.answered[a.scenario_id] = a; });
      updateStatus(quiz.summary);
      const i = firstUnanswered();
      if (i === -1) { show('done'); return; }
      show('quiz');
      renderScenario(i);
    } catch (err) {
      panels.loading.textContent = 'Could not load the simulator: ' + err.message;
    }
  }

  init();
})();
