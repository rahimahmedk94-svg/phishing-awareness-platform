/*
 * Shared helpers for every page.
 *
 * SECURITY: dynamic content is ALWAYS inserted with textContent / DOM nodes,
 * never innerHTML, so text coming from users or the API can't execute as HTML.
 * Every request sends the CSRF token from the <meta> tag in X-CSRF-Token.
 */
(function () {
  'use strict';

  const meta = document.querySelector('meta[name="csrf-token"]');
  const csrfToken = meta ? meta.getAttribute('content') : '';

  async function api(path, options) {
    const opts = options || {};
    const init = {
      method: opts.method || 'GET',
      credentials: 'same-origin',
      headers: { 'Accept': 'application/json' },
    };
    if (init.method !== 'GET') {
      init.headers['Content-Type'] = 'application/json';
      init.headers['X-CSRF-Token'] = csrfToken;
      init.body = JSON.stringify(opts.body || {});
    }
    let response;
    try {
      response = await fetch(path, init);
    } catch (err) {
      throw new Error('Network error – check your connection and try again.');
    }
    let data = null;
    try {
      data = await response.json();
    } catch (err) {
      data = null;
    }
    if (!response.ok) {
      const message = (data && typeof data.error === 'string') ? data.error : 'Request failed (' + response.status + ').';
      const error = new Error(message);
      error.status = response.status;
      throw error;
    }
    return data;
  }

  /** Create an element safely: el('li', {className: 'x', text: 'hello'}, [children]) */
  function el(tag, props, children) {
    const node = document.createElement(tag);
    const p = props || {};
    if (p.className) node.className = p.className;
    if (p.text !== undefined && p.text !== null) node.textContent = String(p.text);
    if (p.attrs) {
      Object.keys(p.attrs).forEach(function (key) { node.setAttribute(key, p.attrs[key]); });
    }
    (children || []).forEach(function (child) {
      if (child === null || child === undefined) return;
      node.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
    });
    return node;
  }

  function clear(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  function showError(node, message) {
    if (!node) return;
    node.textContent = message;
    node.hidden = false;
  }

  function hideError(node) {
    if (!node) return;
    node.textContent = '';
    node.hidden = true;
  }

  function setProgress(wrapper, bar, percent) {
    const value = Math.max(0, Math.min(100, Math.round(percent)));
    if (bar) bar.style.width = value + '%';
    if (wrapper) wrapper.setAttribute('aria-valuenow', String(value));
  }

  function riskClass(level) {
    return 'risk-' + String(level || '').toLowerCase();
  }

  function formatDate(iso) {
    if (!iso) return '—';
    return String(iso).replace('T', ' ').replace('+00:00', '');
  }

  // Mobile navigation toggle
  const toggle = document.querySelector('.nav-toggle');
  const nav = document.getElementById('site-nav');
  if (toggle && nav) {
    toggle.addEventListener('click', function () {
      const open = nav.classList.toggle('open');
      toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
    });
  }

  window.PG = { api: api, el: el, clear: clear, showError: showError, hideError: hideError,
    setProgress: setProgress, riskClass: riskClass, formatDate: formatDate };
})();
