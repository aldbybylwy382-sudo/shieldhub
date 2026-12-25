// ============================================================
// ShieldHub — Main JavaScript
// ============================================================

'use strict';

// ── Language / RTL Management ─────────────────────────────────
const ShieldHub = {
  lang: document.documentElement.lang || 'ar',

  init() {
    this.initSidebar();
    this.initLanguageSwitcher();
    this.initModals();
    this.initAlerts();
    this.initTooltips();
    this.initScanPolling();
    this.initCharts();
    this.initNotifications();
    this.initConfirmModals();
    this.initDoubleSubmitGuard();
    this.applyRTL();
  },

  // ── Live In-App Notifications ─────────────────────────────
  initNotifications() {
    const toggle = document.getElementById('notifToggle');
    const dd = document.getElementById('notifDropdown');
    const badge = document.getElementById('notifBadge');
    const list = document.getElementById('notifList');
    const markAll = document.getElementById('notifMarkAll');
    if (!toggle || !dd || !list) return;

    let cachedItems = [];
    const iconFor = (k) => k === 'critical' ? 'bi-shield-exclamation text-critical'
      : k === 'scan_fail' ? 'bi-x-octagon text-critical'
      : k === 'subscription' ? 'bi-credit-card text-high'
      : 'bi-check-circle text-low';

    const render = (data) => {
      cachedItems = data.items || [];
      const u = data.unread_count || 0;
      if (badge) {
        badge.textContent = u > 9 ? '9+' : String(u);
        badge.style.display = u > 0 ? 'flex' : 'none';
      }
      if (!cachedItems.length) {
        list.innerHTML = `<div class="text-xs text-muted text-center" style="padding:1.25rem;">${this.lang === 'ar' ? 'لا توجد إشعارات جديدة' : 'No new notifications'}</div>`;
        return;
      }
      list.innerHTML = cachedItems.map(it => `
        <a href="${it.url}" class="notif-item ${it.read ? '' : 'unread'}" data-nid="${it.id}">
          <i class="bi ${iconFor(it.kind)}"></i>
          <div style="flex:1;min-width:0;">
            <div class="text-sm fw-bold">${it.title}</div>
            <div class="text-xs text-muted" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${it.detail}</div>
            <div class="text-xs text-muted num" style="opacity:.75;margin-top:2px;">${it.time}</div>
          </div>
        </a>
      `).join('');
      list.querySelectorAll('.notif-item').forEach(a => {
        a.addEventListener('click', () => {
          fetch('/audit/notifications/mark-read/', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-CSRFToken': this.getCSRF() },
            body: JSON.stringify({ ids: [a.dataset.nid] }),
          }).catch(() => {});
        });
      });
    };

    const load = () => fetch('/audit/notifications/', { headers: { Accept: 'application/json' } })
      .then(r => r.ok ? r.json() : null).then(d => d && render(d)).catch(() => {});

    toggle.addEventListener('click', (e) => {
      e.stopPropagation();
      const open = dd.classList.toggle('open');
      dd.setAttribute('aria-hidden', String(!open));
      if (open) load();
    });
    document.addEventListener('click', (e) => {
      if (!dd.contains(e.target) && e.target !== toggle) {
        dd.classList.remove('open');
        dd.setAttribute('aria-hidden', 'true');
      }
    });
    markAll?.addEventListener('click', () => {
      const ids = cachedItems.map(i => i.id);
      if (!ids.length) return;
      fetch('/audit/notifications/mark-read/', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRFToken': this.getCSRF() },
        body: JSON.stringify({ ids }),
      }).then(() => load()).catch(() => {});
    });

    load();
    setInterval(load, 30000);
  },

  // ── Styled Confirm Modal for Destructive Forms ────────────
  initConfirmModals() {
    const modal = document.getElementById('globalConfirmModal');
    const txt = document.getElementById('globalConfirmText');
    const okBtn = document.getElementById('globalConfirmOk');
    if (!modal || !txt || !okBtn) return;
    let pendingForm = null;

    document.querySelectorAll('form[data-confirm]').forEach(form => {
      form.addEventListener('submit', (e) => {
        if (form.dataset.confirmed === '1') return;
        e.preventDefault();
        pendingForm = form;
        txt.textContent = form.dataset.confirm;
        modal.classList.add('open');
      });
    });

    okBtn.addEventListener('click', () => {
      if (!pendingForm) return;
      pendingForm.dataset.confirmed = '1';
      modal.classList.remove('open');
      pendingForm.submit();
      pendingForm = null;
    });
  },

  // ── Prevent Accidental Duplicate Form Submissions ─────────
  initDoubleSubmitGuard() {
    document.querySelectorAll('form[method="post"], form[method="POST"]').forEach(form => {
      form.addEventListener('submit', () => {
        if (form.dataset.confirm && form.dataset.confirmed !== '1') return;
        const btn = form.querySelector('button[type="submit"]');
        if (!btn || btn.disabled) return;
        btn.disabled = true;
        if (btn.dataset.loadingText) {
          btn.innerHTML = `<span class="spinner-inline"></span> ${btn.dataset.loadingText}`;
        }
        setTimeout(() => { btn.disabled = false; }, 12000);
      });
    });
  },

  applyRTL() {
    const isAr = this.lang === 'ar';
    document.body.dir = isAr ? 'rtl' : 'ltr';
    document.body.classList.toggle('lang-en', !isAr);
  },

  // ── Sidebar ───────────────────────────────────────────────
  initSidebar() {
    const toggle = document.getElementById('sidebarToggle');
    const sidebar = document.getElementById('sidebar');
    const content = document.getElementById('mainContent');
    const overlay = document.getElementById('sidebarOverlay');

    if (!sidebar) return;

    const isCollapsed = localStorage.getItem('sidebarCollapsed') === 'true';
    if (isCollapsed && window.innerWidth > 768) {
      sidebar.classList.add('collapsed');
      content?.classList.add('sidebar-collapsed');
    }

    const closeMobileSidebar = () => {
      sidebar.classList.remove('mobile-open');
      overlay?.classList.remove('visible');
      document.body.style.overflow = '';
    };

    toggle?.addEventListener('click', () => {
      const isMobile = window.innerWidth <= 768;
      if (isMobile) {
        const opening = !sidebar.classList.contains('mobile-open');
        sidebar.classList.toggle('mobile-open', opening);
        overlay?.classList.toggle('visible', opening);
        document.body.style.overflow = opening ? 'hidden' : '';
      } else {
        sidebar.classList.toggle('collapsed');
        content?.classList.toggle('sidebar-collapsed');
        localStorage.setItem('sidebarCollapsed', sidebar.classList.contains('collapsed'));
      }
    });

    overlay?.addEventListener('click', closeMobileSidebar);
    sidebar.querySelectorAll('.nav-item').forEach(link => {
      link.addEventListener('click', () => {
        if (window.innerWidth <= 768) closeMobileSidebar();
      });
    });
    window.addEventListener('resize', () => {
      if (window.innerWidth > 768) closeMobileSidebar();
    });
  },

  // ── Language Switcher ─────────────────────────────────────
  initLanguageSwitcher() {
    document.querySelectorAll('[data-lang]').forEach(btn => {
      btn.addEventListener('click', (e) => {
        const lang = e.currentTarget.dataset.lang;
        // Submit Django language form
        const form = document.getElementById('languageForm');
        if (form) {
          form.querySelector('[name=language]').value = lang;
          form.submit();
        }
      });
    });
  },

  // ── Modals ────────────────────────────────────────────────
  initModals() {
    // Open modal
    document.querySelectorAll('[data-modal]').forEach(btn => {
      btn.addEventListener('click', () => {
        const modalId = btn.dataset.modal;
        this.openModal(modalId);
      });
    });

    // Close on overlay click
    document.querySelectorAll('.modal-overlay').forEach(overlay => {
      overlay.addEventListener('click', (e) => {
        if (e.target === overlay) this.closeModal(overlay.id);
      });
    });

    // Close button
    document.querySelectorAll('.modal-close').forEach(btn => {
      btn.addEventListener('click', () => {
        const overlay = btn.closest('.modal-overlay');
        if (overlay) this.closeModal(overlay.id);
      });
    });

    // ESC key
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        document.querySelectorAll('.modal-overlay.open').forEach(o => {
          this.closeModal(o.id);
        });
      }
    });
  },

  openModal(id) {
    const overlay = document.getElementById(id);
    if (overlay) {
      overlay.classList.add('open');
      document.body.style.overflow = 'hidden';
    }
  },

  closeModal(id) {
    const overlay = document.getElementById(id);
    if (overlay) {
      overlay.classList.remove('open');
      document.body.style.overflow = '';
    }
  },

  // ── Auto-dismiss Alerts ───────────────────────────────────
  initAlerts() {
    document.querySelectorAll('.alert[data-auto-dismiss]').forEach(alert => {
      const delay = parseInt(alert.dataset.autoDismiss) || 5000;
      setTimeout(() => {
        alert.style.opacity = '0';
        alert.style.transition = 'opacity 0.5s';
        setTimeout(() => alert.remove(), 500);
      }, delay);
    });

    document.querySelectorAll('.alert-close').forEach(btn => {
      btn.addEventListener('click', () => {
        const alert = btn.closest('.alert');
        alert.style.opacity = '0';
        setTimeout(() => alert.remove(), 300);
      });
    });
  },

  // ── Tooltips ──────────────────────────────────────────────
  initTooltips() {
    document.querySelectorAll('[data-tooltip]').forEach(el => {
      el.addEventListener('mouseenter', (e) => {
        const tip = document.createElement('div');
        tip.className = 'tooltip-bubble';
        tip.textContent = el.dataset.tooltip;
        tip.style.cssText = `
          position:fixed; background:#0D1B2A; color:#E8ECF0;
          padding:4px 10px; border-radius:6px; font-size:12px;
          pointer-events:none; z-index:9999; border:1px solid rgba(255,255,255,0.1);
          box-shadow:0 4px 12px rgba(0,0,0,0.5);
        `;
        document.body.appendChild(tip);

        const rect = el.getBoundingClientRect();
        tip.style.top = `${rect.top - tip.offsetHeight - 8}px`;
        tip.style.left = `${rect.left + rect.width/2 - tip.offsetWidth/2}px`;
        el._tooltip = tip;
      });

      el.addEventListener('mouseleave', () => {
        el._tooltip?.remove();
        el._tooltip = null;
      });
    });
  },

  // ── Scan Status Polling ───────────────────────────────────
  initScanPolling() {
    const scanStatusElements = document.querySelectorAll('[data-scan-job]');
    if (!scanStatusElements.length) return;

    scanStatusElements.forEach(el => {
      const jobId = el.dataset.scanJob;
      if (['pending', 'running'].includes(el.dataset.status)) {
        this.pollScanStatus(jobId, el);
      }
    });
  },

  pollScanStatus(jobId, container, interval = 3000) {
    const poll = async () => {
      try {
        const res = await fetch(`/api/scanner/jobs/${jobId}/status/`, {
          headers: {
            'X-CSRFToken': this.getCSRF(),
            'Accept': 'application/json',
          }
        });
        if (!res.ok) return;
        const data = await res.json();

        this.updateScanUI(container, data);

        if (['pending', 'running'].includes(data.status)) {
          setTimeout(poll, interval);
        } else {
          // Scan finished — reload page to show results
          if (data.status === 'completed') {
            setTimeout(() => window.location.reload(), 1000);
          }
        }
      } catch (err) {
        console.warn('Polling error:', err);
        setTimeout(poll, interval * 2);
      }
    };
    poll();
  },

  updateScanUI(container, data) {
    const statusEl = container.querySelector('[data-status-label]');
    const progressEl = container.querySelector('[data-progress-bar]');
    const stepEl = container.querySelector('[data-current-step]');

    if (statusEl) statusEl.textContent = data.status_display || data.status;
    if (progressEl) progressEl.style.width = `${data.progress_percent || 0}%`;
    if (stepEl) stepEl.textContent = data.current_step || '';
  },

  // ── Charts (using Chart.js if available) ─────────────────
  initCharts() {
    if (window.ShieldCharts) { ShieldCharts.init(); return; }
    this.initScoreGauge();
    this.initVulnChart();
    this.initTrendChart();
  },

  initScoreGauge() {
    const canvas = document.getElementById('scoreGaugeChart');
    if (!canvas || !window.Chart) return;

    const score = parseFloat(canvas.dataset.score) || 0;
    const color = score >= 85 ? '#2ED573' :
                  score >= 70 ? '#00C9A7' :
                  score >= 50 ? '#FFA502' : '#FF4757';

    new Chart(canvas, {
      type: 'doughnut',
      data: {
        datasets: [{
          data: [score, 100 - score],
          backgroundColor: [color, 'rgba(255,255,255,0.05)'],
          borderWidth: 0,
          circumference: 270,
          rotation: 225,
        }]
      },
      options: {
        cutout: '78%',
        responsive: true,
        maintainAspectRatio: true,
        plugins: { legend: { display: false }, tooltip: { enabled: false } },
      }
    });
  },

  initVulnChart() {
    const canvas = document.getElementById('vulnSeverityChart');
    if (!canvas || !window.Chart) return;

    const data = JSON.parse(canvas.dataset.counts || '{}');
    const isAr = this.lang === 'ar';

    new Chart(canvas, {
      type: 'bar',
      data: {
        labels: [
          isAr ? 'حرج' : 'Critical',
          isAr ? 'عالٍ' : 'High',
          isAr ? 'متوسط' : 'Medium',
          isAr ? 'منخفض' : 'Low',
        ],
        datasets: [{
          data: [data.critical || 0, data.high || 0, data.medium || 0, data.low || 0],
          backgroundColor: ['#FF4757', '#FFA502', '#ECCC68', '#2ED573'],
          borderRadius: 6,
          borderWidth: 0,
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { grid: { color: 'rgba(255,255,255,0.05)' }, ticks: { color: '#A8B4BF' } },
          y: {
            grid: { color: 'rgba(255,255,255,0.05)' },
            ticks: { color: '#A8B4BF', stepSize: 1 },
            beginAtZero: true,
          }
        }
      }
    });
  },

  initTrendChart() {
    const canvas = document.getElementById('scoreTrendChart');
    if (!canvas || !window.Chart) return;

    const scores = JSON.parse(canvas.dataset.scores || '[]');
    const labels = JSON.parse(canvas.dataset.labels || '[]');

    new Chart(canvas, {
      type: 'line',
      data: {
        labels,
        datasets: [{
          data: scores,
          borderColor: '#00C9A7',
          backgroundColor: 'rgba(0,201,167,0.1)',
          borderWidth: 2,
          fill: true,
          tension: 0.4,
          pointBackgroundColor: '#00C9A7',
          pointRadius: 4,
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { grid: { color: 'rgba(255,255,255,0.05)' }, ticks: { color: '#A8B4BF' } },
          y: {
            grid: { color: 'rgba(255,255,255,0.05)' },
            ticks: { color: '#A8B4BF' },
            min: 0, max: 100,
          }
        }
      }
    });
  },

  // ── Utilities ─────────────────────────────────────────────
  getCSRF() {
    const name = 'csrftoken';
    const cookies = document.cookie.split(';');
    for (const c of cookies) {
      const [k, v] = c.trim().split('=');
      if (k === name) return decodeURIComponent(v);
    }
    return document.querySelector('[name=csrfmiddlewaretoken]')?.value || '';
  },

  showNotification(message, type = 'info') {
    const container = document.getElementById('notificationContainer') ||
      (() => {
        const d = document.createElement('div');
        d.id = 'notificationContainer';
        d.style.cssText = 'position:fixed;top:1rem;inset-inline-end:1rem;z-index:9999;display:flex;flex-direction:column;gap:0.5rem;';
        document.body.appendChild(d);
        return d;
      })();

    const alert = document.createElement('div');
    alert.className = `alert alert-${type}`;
    alert.style.cssText = 'min-width:280px;max-width:400px;animation:slideIn 0.3s ease;';
    alert.innerHTML = `
      <i class="bi bi-${type === 'success' ? 'check-circle' : type === 'danger' ? 'exclamation-triangle' : 'info-circle'}"></i>
      <span>${message}</span>
      <button class="alert-close ms-auto" onclick="this.closest('.alert').remove()">×</button>
    `;
    container.appendChild(alert);
    setTimeout(() => { alert.style.opacity = '0'; setTimeout(() => alert.remove(), 300); }, 5000);
  },

  async apiRequest(url, method = 'GET', data = null) {
    const opts = {
      method,
      headers: {
        'X-CSRFToken': this.getCSRF(),
        'Content-Type': 'application/json',
        'Accept': 'application/json',
      }
    };
    if (data) opts.body = JSON.stringify(data);
    const res = await fetch(url, opts);
    if (!res.ok) {
      const err = await res.json().catch(() => ({ error: res.statusText }));
      throw new Error(err.error || err.detail || 'API Error');
    }
    return res.json();
  },
};

// ── Init ──────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => ShieldHub.init());

// ── Scan Launch ───────────────────────────────────────────────
async function launchScan(assetId, scanType) {
  const btn = document.querySelector(`[data-launch-scan="${assetId}"]`);
  if (btn) {
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner" style="width:16px;height:16px;border-width:2px;"></span>';
  }

  try {
    const data = await ShieldHub.apiRequest('/api/scanner/jobs/', 'POST', {
      asset: assetId,
      scan_type: scanType,
    });
    ShieldHub.showNotification(
      document.documentElement.lang === 'ar'
        ? 'تم بدء الفحص بنجاح'
        : 'Scan started successfully',
      'success'
    );
    setTimeout(() => window.location.href = `/scanner/jobs/${data.id}/`, 1500);
  } catch (err) {
    ShieldHub.showNotification(err.message, 'danger');
    if (btn) { btn.disabled = false; btn.innerHTML = 'بدء الفحص'; }
  }
}
