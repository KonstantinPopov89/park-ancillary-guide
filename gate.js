(function () {
  'use strict';

  const REMEMBER_KEY = 'pag_remembered_access';
  const MAX_CONCURRENCY = 8;
  const ENC = new TextEncoder();

  const gateEl = document.getElementById('access-gate');
  const mountEl = document.getElementById('app-mount');
  const formEl = document.getElementById('access-form');
  const passEl = document.getElementById('password-input');
  const remEl = document.getElementById('remember-check');
  const btnEl = document.getElementById('unlock-btn');
  const errEl = document.getElementById('gate-error');

  let manifestCache = null;
  let activeKey = null;
  let mimesMap = {};
  let registryLoadedPromise = null;
  const blobUrlPromises = new Map();
  const createdBlobUrls = [];

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function getManifest() {
    if (manifestCache) return manifestCache;
    const res = await fetch('./vault/manifest.json', { cache: 'no-store' });
    if (!res.ok) throw new Error('Не удалось загрузить параметры шифрования');
    manifestCache = await res.json();
    return manifestCache;
  }

  async function deriveAesKey(password) {
    const manifest = await getManifest();
    const baseKey = await crypto.subtle.importKey(
      'raw',
      ENC.encode(password),
      'PBKDF2',
      false,
      ['deriveKey']
    );
    return crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: b64ToBytes(manifest.salt),
        iterations: manifest.iter || 200000,
        hash: 'SHA-256'
      },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    );
  }

  async function decryptFile(relPath, key) {
    const res = await fetch('./' + relPath);
    if (!res.ok) throw new Error('Ошибка загрузки ' + relPath + ' (' + res.status + ')');
    const raw = await res.arrayBuffer();
    if (raw.byteLength <= 28) throw new Error('Повреждён зашифрованный блок');
    const iv = new Uint8Array(raw, 0, 12);
    const ct = new Uint8Array(raw, 12);
    return crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
  }

  async function gunzipJson(plainBuf) {
    const stream = new Blob([plainBuf]).stream().pipeThrough(new DecompressionStream('gzip'));
    return new Response(stream).json();
  }

  function runScriptText(code) {
    return new Promise((resolve, reject) => {
      const blob = new Blob([code], { type: 'text/javascript;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const script = document.createElement('script');
      script.src = url;
      script.onload = () => {
        URL.revokeObjectURL(url);
        resolve();
      };
      script.onerror = () => {
        URL.revokeObjectURL(url);
        reject(new Error('Не удалось запустить модуль приложения'));
      };
      document.head.appendChild(script);
    });
  }

  /* Concurrency-limited encrypted image loader */
  const queue = [];
  let inFlight = 0;

  function pumpQueue() {
    while (inFlight < MAX_CONCURRENCY && queue.length > 0) {
      const job = queue.shift();
      inFlight++;
      Promise.resolve()
        .then(job.run)
        .then(job.resolve, job.reject)
        .finally(() => {
          inFlight--;
          pumpQueue();
        });
    }
  }

  function scheduleTask(fn, urgent) {
    return new Promise((resolve, reject) => {
      const item = { run: fn, resolve, reject };
      if (urgent) queue.unshift(item);
      else queue.push(item);
      pumpQueue();
    });
  }

  function getDecryptedAssetUrl(encPath, urgent) {
    if (blobUrlPromises.has(encPath)) return blobUrlPromises.get(encPath);
    const p = scheduleTask(async () => {
      const plain = await decryptFile(encPath, activeKey);
      const mime = mimesMap[encPath] || 'application/octet-stream';
      const blob = new Blob([plain], { type: mime });
      const url = URL.createObjectURL(blob);
      createdBlobUrls.push(url);
      return url;
    }, urgent).catch(err => {
      blobUrlPromises.delete(encPath);
      throw err;
    });
    blobUrlPromises.set(encPath, p);
    return p;
  }

  function bindImg(img, encPath, urgent) {
    if (!img || !encPath) return Promise.resolve();
    return getDecryptedAssetUrl(encPath, Boolean(urgent)).then(url => {
      if (!urgent && img.dataset.enc && img.dataset.enc !== encPath) return;
      img.removeAttribute('data-enc');
      if (img.src !== url) {
        return new Promise(res => {
          img.onload = () => res();
          img.onerror = () => res();
          img.src = url;
          if (img.complete) res();
        });
      }
      return undefined;
    }).catch(() => {});
  }

  async function ensureLoaded(rootEl) {
    const scope = rootEl || mountEl;
    const imgs = [...scope.querySelectorAll('img[data-enc]')];
    await Promise.all(imgs.map(img => bindImg(img, img.dataset.enc, true)));
  }

  function setupObservers() {
    const io = new IntersectionObserver(entries => {
      for (const entry of entries) {
        if (!entry.isIntersecting) continue;
        const img = entry.target;
        io.unobserve(img);
        const encPath = img.dataset.enc;
        if (encPath) bindImg(img, encPath, false);
      }
    }, { rootMargin: '600px' });

    const observed = new WeakSet();
    const kickVisible = () => {
      const margin = 650;
      const vh = window.innerHeight || 900;
      const imgs = mountEl.querySelectorAll('.presentation-slide.is-active img[data-enc], dialog[open] img[data-enc]');
      imgs.forEach(img => {
        if (!observed.has(img)) {
          observed.add(img);
          io.observe(img);
        }
        if (img.closest('details:not([open])')) return;
        const r = img.getBoundingClientRect();
        if ((r.width > 0 || r.height > 0) && r.bottom >= -margin && r.top <= vh + margin) {
          io.unobserve(img);
          bindImg(img, img.dataset.enc, false);
        }
      });
    };

    let rafId = 0;
    const scheduleScan = () => {
      if (rafId) return;
      rafId = requestAnimationFrame(() => {
        rafId = 0;
        kickVisible();
      });
    };

    const mo = new MutationObserver(scheduleScan);
    mo.observe(mountEl, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ['class', 'open']
    });
    mountEl.addEventListener('toggle', scheduleScan, true);
    window.addEventListener('beforeprint', () => {
      ensureLoaded(mountEl);
    });

    kickVisible();
  }

  async function loadRegistry() {
    if (window.ANCILLARY) return;
    if (!registryLoadedPromise) {
      registryLoadedPromise = (async () => {
        const plain = await decryptFile('vault/registry.enc', activeKey);
        const reg = await gunzipJson(plain);
        await runScriptText(reg.coreJs);
        await Promise.all([
          runScriptText(reg.fastpassJs),
          runScriptText(reg.sourcesJs)
        ]);
      })().catch(err => {
        registryLoadedPromise = null;
        throw err;
      });
    }
    return registryLoadedPromise;
  }

  function logout() {
    try { localStorage.removeItem(REMEMBER_KEY); } catch (_e) {}
    activeKey = null;
    for (const u of createdBlobUrls) {
      try { URL.revokeObjectURL(u); } catch (_e) {}
    }
    location.reload();
  }

  async function unlock(password, fromStorage) {
    if (!(window.crypto && crypto.subtle && typeof DecompressionStream === 'function')) {
      errEl.textContent = 'Браузер не поддерживает Web Crypto или распаковку gzip.';
      return false;
    }

    btnEl.disabled = true;
    btnEl.textContent = 'Открываем...';
    errEl.textContent = '';

    let key;
    let payload;
    try {
      key = await deriveAesKey(password);
      const plain = await decryptFile('vault/app.enc', key);
      payload = await gunzipJson(plain);
    } catch (err) {
      btnEl.disabled = false;
      btnEl.textContent = 'Открыть справочник';
      if (err && err.name === 'OperationError') {
        if (fromStorage) {
          try { localStorage.removeItem(REMEMBER_KEY); } catch (_e) {}
          errEl.textContent = 'Сохранённый пароль больше не подходит. Введите его снова.';
        } else {
          errEl.textContent = 'Пароль не подошёл. Попробуйте ещё раз.';
        }
      } else {
        errEl.textContent = 'Не удалось открыть справочник: ' + (err && err.message ? err.message : 'ошибка загрузки');
      }
      return false;
    }

    try {
      if (remEl.checked) {
        try { localStorage.setItem(REMEMBER_KEY, password); } catch (_e) {}
      } else if (!fromStorage) {
        try { localStorage.removeItem(REMEMBER_KEY); } catch (_e) {}
      }
    } catch (_e) {}

    activeKey = key;
    mimesMap = payload.mimes || {};
    window.__GUIDE_RAT__ = payload.bundle;
    window.__VAULT__ = {
      bindImg,
      ensureLoaded,
      loadRegistry,
      logout
    };

    const styleEl = document.createElement('style');
    styleEl.id = 'vault-css';
    styleEl.textContent = payload.css;
    document.head.appendChild(styleEl);

    mountEl.innerHTML = payload.bodyHtml;
    gateEl.hidden = true;
    mountEl.hidden = false;

    const logoutBtn = document.getElementById('vault-logout-btn');
    if (logoutBtn) logoutBtn.addEventListener('click', logout);

    setupObservers();
    await runScriptText(payload.appJs);
    return true;
  }

  formEl.addEventListener('submit', e => {
    e.preventDefault();
    const candidate = passEl.value.trim();
    if (!candidate) {
      errEl.textContent = 'Введите пароль.';
      passEl.focus();
      return;
    }
    unlock(candidate, false);
  });

  document.addEventListener('DOMContentLoaded', () => {
    let saved = null;
    try { saved = localStorage.getItem(REMEMBER_KEY); } catch (_e) {}
    if (saved) {
      remEl.checked = true;
      unlock(saved, true);
    }
  });
})();
