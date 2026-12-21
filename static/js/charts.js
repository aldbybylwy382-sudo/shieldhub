'use strict';
/* ShieldHub — Data visualisation layer (Chart.js 4)
   Gradient fills, custom tooltips, category-banded gauge, RTL/LTR aware. */
const ShieldCharts = (() => {
  const COLOR = {
    teal: '#00C9A7', tealLight: '#5CF0D3', crit: '#FF4757', high: '#FFA502',
    med: '#ECCC68', low: '#2ED573', info: '#A8B4BF',
    text: '#9FB0C1', grid: 'rgba(255,255,255,0.055)',
  };
  const isAr = () => (document.documentElement.lang || 'ar') === 'ar';
  const nf = (n) => new Intl.NumberFormat(isAr() ? 'ar-u-nu-latn' : 'en-US', { maximumFractionDigits: 1 }).format(n);
  const T = (ar, en) => (isAr() ? ar : en);

  const categoryOf = (s) => s >= 85 ? 'excellent' : s >= 70 ? 'good' : s >= 50 ? 'warning' : 'critical';
  const categoryColor = (s) => ({ excellent: COLOR.low, good: COLOR.teal, warning: COLOR.high, critical: COLOR.crit }[categoryOf(s)]);
  const categoryLabel = (s) => ({
    excellent: T('ممتاز', 'Excellent'), good: T('جيد', 'Good'),
    warning: T('تحذير', 'Warning'), critical: T('خطر حرج', 'Critical Risk'),
  }[categoryOf(s)]);

  const parse = (el, attr, fallback) => {
    try { return JSON.parse(el.getAttribute(attr) || el.dataset[attr] || ''); } catch (e) { return fallback; }
  };
  const make = (canvas, cfg) => {
    const prev = Chart.getChart(canvas);
    if (prev) prev.destroy();
    return new Chart(canvas, cfg);
  };
  const vGradient = (ctx, area, top, bottom) => {
    const g = ctx.createLinearGradient(0, area.top, 0, area.bottom);
    g.addColorStop(0, top); g.addColorStop(1, bottom); return g;
  };

  const tooltip = (extra = {}) => ({
    enabled: true, backgroundColor: 'rgba(9,20,33,.97)', borderColor: 'rgba(0,201,167,.4)',
    borderWidth: 1, padding: 12, cornerRadius: 10, boxPadding: 5, usePointStyle: true,
    titleColor: '#fff', bodyColor: '#E8ECF0', titleFont: { weight: '700', size: 13 },
    bodyFont: { size: 12 }, rtl: isAr(), textDirection: isAr() ? 'rtl' : 'ltr',
    caretSize: 6, displayColors: true, ...extra,
  });

  /* plugin: message when a chart has no data */
  const noData = {
    id: 'noData',
    afterDraw(chart, _a, opts) {
      if (!opts || !opts.active) return;
      const { ctx, chartArea: a } = chart;
      ctx.save(); ctx.fillStyle = COLOR.text; ctx.textAlign = 'center';
      ctx.font = `600 13px ${Chart.defaults.font.family}`;
      ctx.fillText(opts.text, (a.left + a.right) / 2, (a.top + a.bottom) / 2);
      ctx.restore();
    },
  };

  /* ---------- 1) Security Score gauge (4 category bands) ---------- */
  const bandsPlugin = {
    id: 'scoreBands',
    beforeDatasetsDraw(chart, _a, opts) {
      const meta = chart.getDatasetMeta(0).data[0];
      if (!meta) return;
      const { ctx } = chart;
      const cx = meta.x, cy = meta.y, outer = meta.outerRadius + 9, w = 5;
      const start = Math.PI * 0.75, span = Math.PI * 1.5;
      const bands = [[0, 50, COLOR.crit], [50, 70, COLOR.high], [70, 85, COLOR.teal], [85, 100, COLOR.low]];
      ctx.save(); ctx.lineWidth = w; ctx.lineCap = 'butt';
      bands.forEach(([from, to, col]) => {
        ctx.beginPath();
        ctx.strokeStyle = col; ctx.globalAlpha = opts.score >= from && opts.score <= to ? 1 : .35;
        ctx.arc(cx, cy, outer, start + span * from / 100 + .012, start + span * to / 100 - .012);
        ctx.stroke();
      });
      ctx.restore();
    },
  };
  function gauge(canvas) {
    const score = Math.max(0, Math.min(100, parseFloat(canvas.dataset.score) || 0));
    const color = categoryColor(score);
    make(canvas, {
      type: 'doughnut',
      data: { datasets: [{
        data: [score, 100 - score],
        backgroundColor: (c) => {
          const a = c.chart.chartArea; if (!a) return color;
          const g = c.chart.ctx.createLinearGradient(a.left, a.top, a.right, a.bottom);
          g.addColorStop(0, color); g.addColorStop(1, color + 'AA'); return [g, 'rgba(255,255,255,0.06)'][c.dataIndex];
        },
        borderWidth: 0, borderRadius: 14, circumference: 270, rotation: 225, spacing: 0,
      }] },
      options: {
        cutout: '80%', responsive: true, maintainAspectRatio: true, layout: { padding: 12 },
        animation: { duration: 1100, easing: 'easeOutQuart' },
        plugins: {
          legend: { display: false },
          scoreBands: { score },
          tooltip: tooltip({
            filter: (i) => i.dataIndex === 0,
            callbacks: { title: () => T('درجة الأمان', 'Security Score'),
              label: () => ` ${nf(score)} / 100 — ${categoryLabel(score)}` },
          }),
        },
      },
      plugins: [bandsPlugin],
    });
  }

  /* ---------- 2) Severity distribution (doughnut + centre total) ---------- */
  function severity(canvas) {
    const d = parse(canvas, 'data-counts', {});
    const vals = [d.critical || 0, d.high || 0, d.medium || 0, d.low || 0];
    const total = vals.reduce((a, b) => a + b, 0);
    const labels = [T('حرج', 'Critical'), T('عالٍ', 'High'), T('متوسط', 'Medium'), T('منخفض', 'Low')];
    const cols = [COLOR.crit, COLOR.high, COLOR.med, COLOR.low];
    const centre = canvas.parentElement.querySelector('.chart-total');
    if (centre) centre.textContent = nf(total);
    make(canvas, {
      type: 'doughnut',
      data: { labels, datasets: [{
        data: total ? vals : [1], backgroundColor: total ? cols : ['rgba(255,255,255,.07)'],
        borderColor: 'rgba(13,27,42,1)', borderWidth: 3, borderRadius: 6, hoverOffset: 8,
      }] },
      options: {
        cutout: '68%', responsive: true, maintainAspectRatio: false,
        animation: { duration: 900, easing: 'easeOutCubic' },
        plugins: {
          noData: { active: !total, text: T('لا توجد ثغرات مفتوحة', 'No open vulnerabilities') },
          legend: { display: !!total, position: 'bottom',
            labels: { color: COLOR.text, usePointStyle: true, pointStyle: 'circle', boxWidth: 8, padding: 14,
              font: { size: 11, weight: '600' },
              generateLabels: (chart) => labels.map((l, i) => ({
                text: `${l} · ${nf(vals[i])}`, fillStyle: cols[i], strokeStyle: cols[i],
                fontColor: '#DCE6F0', hidden: false, index: i, pointStyle: 'circle' })) } },
          tooltip: tooltip({
            enabled: !!total,
            callbacks: { label: (c) => ` ${c.label}: ${nf(c.parsed)} (${nf(c.parsed / total * 100)}%)` },
          }),
        },
      },
      plugins: [noData],
    });
  }

  /* ---------- 3) CIA principles impact (horizontal gradient bars) ---------- */
  function cia(canvas) {
    const d = parse(canvas, 'data-cia', {});
    const vals = [d.confidentiality || 0, d.integrity || 0, d.availability || 0];
    const total = vals.reduce((a, b) => a + b, 0);
    const labels = [T('السرية (×1.2)', 'Confidentiality (×1.2)'), T('النزاهة (×1.1)', 'Integrity (×1.1)'), T('التوافر (×1.0)', 'Availability (×1.0)')];
    const pairs = [['#FF6B7A', '#FF4757'], ['#FFC14D', '#FFA502'], ['#5CF0D3', '#00C9A7']];
    make(canvas, {
      type: 'bar',
      data: { labels, datasets: [{
        data: vals, borderRadius: 8, borderSkipped: false, barPercentage: .62, categoryPercentage: .8,
        backgroundColor: (c) => {
          const a = c.chart.chartArea; if (!a) return pairs[c.dataIndex][1];
          const g = c.chart.ctx.createLinearGradient(a.left, 0, a.right, 0);
          g.addColorStop(0, pairs[c.dataIndex][0] + '55'); g.addColorStop(1, pairs[c.dataIndex][1]); return g;
        },
      }] },
      options: {
        indexAxis: 'y', responsive: true, maintainAspectRatio: false,
        animation: { duration: 900, easing: 'easeOutCubic' },
        layout: { padding: isAr() ? { left: 28, right: 6 } : { right: 28, left: 6 } },
        plugins: {
          noData: { active: !total, text: T('لا توجد بيانات', 'No data') },
          legend: { display: false },
          tooltip: tooltip({
            displayColors: false,
            callbacks: { label: (c) => ` ${nf(c.parsed.x)} ${T('ثغرة', 'findings')}${total ? ` (${nf(c.parsed.x / total * 100)}%)` : ''}` },
          }),
        },
        scales: {
          x: { beginAtZero: true, grace: '15%', ticks: { precision: 0, color: COLOR.text, font: { size: 10 } },
               grid: { color: COLOR.grid }, border: { display: false }, reverse: isAr() },
          y: { ticks: { color: '#DCE6F0', font: { size: 11, weight: '600' } }, grid: { display: false },
               border: { display: false }, position: isAr() ? 'right' : 'left' },
        },
      },
      plugins: [noData, {
        id: 'barValues',
        afterDatasetsDraw(chart) {
          const { ctx } = chart; ctx.save(); ctx.fillStyle = '#fff';
          ctx.font = `700 11px ${Chart.defaults.font.family}`; ctx.textBaseline = 'middle';
          chart.getDatasetMeta(0).data.forEach((bar, i) => {
            if (!vals[i]) return;
            ctx.textAlign = isAr() ? 'right' : 'left';
            ctx.fillText(nf(vals[i]), bar.x + (isAr() ? -8 : 8), bar.y);
          });
          ctx.restore();
        },
      }],
    });
  }

  /* ---------- 4) Score trend (smooth gradient area + threshold lines) ---------- */
  const thresholds = {
    id: 'thresholds',
    beforeDatasetsDraw(chart) {
      const { ctx, chartArea: a, scales: { y } } = chart; if (!a) return;
      ctx.save(); ctx.setLineDash([4, 5]); ctx.lineWidth = 1;
      [[85, COLOR.low], [70, COLOR.teal], [50, COLOR.high]].forEach(([v, c]) => {
        const py = y.getPixelForValue(v);
        ctx.strokeStyle = c + '55'; ctx.beginPath(); ctx.moveTo(a.left, py); ctx.lineTo(a.right, py); ctx.stroke();
      });
      ctx.restore();
    },
  };
  function trend(canvas) {
    const scores = parse(canvas, 'data-scores', []);
    const labels = parse(canvas, 'data-labels', []);
    make(canvas, {
      type: 'line',
      data: { labels, datasets: [{
        data: scores, tension: .42, cubicInterpolationMode: 'monotone', fill: true, borderWidth: 3,
        borderColor: (c) => { const a = c.chart.chartArea; if (!a) return COLOR.teal;
          const g = c.chart.ctx.createLinearGradient(a.left, 0, a.right, 0);
          g.addColorStop(0, '#00A98C'); g.addColorStop(1, '#5CF0D3'); return g; },
        backgroundColor: (c) => { const a = c.chart.chartArea; return a ? vGradient(c.chart.ctx, a, 'rgba(0,201,167,.38)', 'rgba(0,201,167,0)') : 'rgba(0,201,167,.2)'; },
        pointBackgroundColor: (c) => categoryColor(c.raw || 0), pointBorderColor: '#0D1B2A', pointBorderWidth: 2,
        pointRadius: 5, pointHoverRadius: 8, pointHoverBorderWidth: 3,
      }] },
      options: {
        responsive: true, maintainAspectRatio: false, interaction: { mode: 'index', intersect: false },
        layout: { padding: { left: 16, right: 16, top: 8, bottom: 2 } },
        animation: { duration: 1000, easing: 'easeOutQuart' },
        plugins: {
          noData: { active: !scores.length, text: T('لا توجد فحوصات بعد', 'No scans yet') },
          legend: { display: false },
          tooltip: tooltip({
            displayColors: false,
            callbacks: {
              title: (i) => i[0].label,
              label: (c) => ` ${T('درجة الأمان', 'Security Score')}: ${nf(c.parsed.y)} / 100`,
              afterLabel: (c) => ` ${categoryLabel(c.parsed.y)}`,
            },
          }),
        },
        scales: {
          x: { grid: { display: false }, border: { display: false }, ticks: { color: COLOR.text, font: { size: 10 } }, reverse: isAr() },
          y: { min: 0, max: 100, ticks: { stepSize: 25, color: COLOR.text, font: { size: 10 } },
               grid: { color: COLOR.grid }, border: { display: false }, position: isAr() ? 'right' : 'left' },
        },
      },
      plugins: [noData, thresholds],
    });
  }

  /* ---------- 5) Top vulnerable assets (horizontal gradient bars) ---------- */
  function topAssets(canvas) {
    const d = parse(canvas, 'data-assets', { labels: [], counts: [] });
    const labels = d.labels || [];
    const vals = d.counts || [];
    make(canvas, {
      type: 'bar',
      data: { labels, datasets: [{
        data: vals, borderRadius: 8, borderSkipped: false, barPercentage: .62,
        backgroundColor: (c) => {
          const a = c.chart.chartArea; if (!a) return COLOR.high;
          const g = c.chart.ctx.createLinearGradient(a.left, 0, a.right, 0);
          g.addColorStop(0, '#FF475755'); g.addColorStop(1, '#FF4757'); return g;
        },
      }] },
      options: {
        indexAxis: 'y', responsive: true, maintainAspectRatio: false,
        layout: { padding: isAr() ? { left: 26, right: 6 } : { right: 26, left: 6 } },
        plugins: {
          noData: { active: !vals.length, text: T('لا توجد أصول مصابة', 'No vulnerable assets') },
          legend: { display: false },
          tooltip: tooltip({ displayColors: false, callbacks: { label: (c) => ` ${nf(c.parsed.x)} ${T('ثغرة مفتوحة', 'open findings')}` } }),
        },
        scales: {
          x: { beginAtZero: true, grace: '15%', ticks: { precision: 0, color: COLOR.text, font: { size: 10 } },
               grid: { color: COLOR.grid }, border: { display: false }, reverse: isAr() },
          y: { ticks: { color: '#DCE6F0', font: { size: 11, weight: '600' } }, grid: { display: false },
               border: { display: false }, position: isAr() ? 'right' : 'left' },
        },
      },
      plugins: [noData, {
        id: 'assetBarVals',
        afterDatasetsDraw(chart) {
          const { ctx } = chart; ctx.save(); ctx.fillStyle = '#fff';
          ctx.font = `700 11px ${Chart.defaults.font.family}`; ctx.textBaseline = 'middle';
          chart.getDatasetMeta(0).data.forEach((bar, i) => {
            if (!vals[i]) return;
            ctx.textAlign = isAr() ? 'right' : 'left';
            ctx.fillText(nf(vals[i]), bar.x + (isAr() ? -8 : 8), bar.y);
          });
          ctx.restore();
        },
      }],
    });
  }

  /* ---------- 6) Scans activity over time (vertical gradient bars) ---------- */
  function scansActivity(canvas) {
    const d = parse(canvas, 'data-activity', { labels: [], counts: [] });
    const labels = d.labels || [];
    const vals = d.counts || [];
    make(canvas, {
      type: 'bar',
      data: { labels, datasets: [{
        data: vals, borderRadius: 8, borderSkipped: false, maxBarThickness: 36,
        backgroundColor: (c) => {
          const a = c.chart.chartArea; if (!a) return COLOR.teal;
          return vGradient(c.chart.ctx, a, '#5CF0D3', 'rgba(0,201,167,0.22)');
        },
      }] },
      options: {
        responsive: true, maintainAspectRatio: false,
        layout: { padding: { left: 10, right: 10, top: 8, bottom: 2 } },
        plugins: {
          noData: { active: !vals.length, text: T('لا توجد فحوصات بعد', 'No scans yet') },
          legend: { display: false },
          tooltip: tooltip({ displayColors: false, callbacks: { label: (c) => ` ${nf(c.parsed.y)} ${T('فحص', 'scans')}` } }),
        },
        scales: {
          x: { grid: { display: false }, border: { display: false }, ticks: { color: COLOR.text, font: { size: 10 } }, reverse: isAr() },
          y: { beginAtZero: true, grace: '15%', ticks: { precision: 0, color: COLOR.text, font: { size: 10 } },
               grid: { color: COLOR.grid }, border: { display: false }, position: isAr() ? 'right' : 'left' },
        },
      },
      plugins: [noData],
    });
  }

  function init() {
    if (!window.Chart) return;
    Chart.defaults.font.family = isAr() ? "'Cairo', sans-serif" : "'Inter', sans-serif";
    Chart.defaults.color = COLOR.text;
    const q = (id) => document.getElementById(id);
    if (q('scoreGaugeChart')) gauge(q('scoreGaugeChart'));
    if (q('vulnSeverityChart')) severity(q('vulnSeverityChart'));
    if (q('ciaChart')) cia(q('ciaChart'));
    if (q('scoreTrendChart')) trend(q('scoreTrendChart'));
    if (q('topAssetsChart')) topAssets(q('topAssetsChart'));
    if (q('scansActivityChart')) scansActivity(q('scansActivityChart'));
  }
  return { init, categoryColor, categoryLabel };
})();
window.ShieldCharts = ShieldCharts;
