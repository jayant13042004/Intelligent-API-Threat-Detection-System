/**
 * dashboard.js — Intelligent API Threat Detection Dashboard
 * ==========================================================
 * Fetches data from backend API and renders interactive
 * Chart.js visualizations + dynamic tables.
 */

// ─── Configuration ───────────────────────────────────────────
const API_BASE = '';  // Same origin

// ─── Chart Instances ─────────────────────────────────────────
let trafficChart = null;
let topIpsChart = null;
let alertTypeChart = null;
let severityChart = null;

// ─── Chart.js Global Config ─────────────────────────────────
Chart.defaults.color = '#9ca3af';
Chart.defaults.font.family = "'Inter', sans-serif";
Chart.defaults.plugins.legend.labels.padding = 16;
Chart.defaults.plugins.legend.labels.usePointStyle = true;

// ─── Color Palette ───────────────────────────────────────────
const COLORS = {
    blue: 'rgba(99, 102, 241, 1)',
    blueAlpha: 'rgba(99, 102, 241, 0.2)',
    cyan: 'rgba(34, 211, 238, 1)',
    cyanAlpha: 'rgba(34, 211, 238, 0.2)',
    green: 'rgba(52, 211, 153, 1)',
    greenAlpha: 'rgba(52, 211, 153, 0.2)',
    yellow: 'rgba(251, 191, 36, 1)',
    yellowAlpha: 'rgba(251, 191, 36, 0.2)',
    orange: 'rgba(251, 146, 60, 1)',
    orangeAlpha: 'rgba(251, 146, 60, 0.2)',
    red: 'rgba(248, 113, 113, 1)',
    redAlpha: 'rgba(248, 113, 113, 0.2)',
    purple: 'rgba(167, 139, 250, 1)',
    purpleAlpha: 'rgba(167, 139, 250, 0.2)',
};

const BAR_COLORS = [
    COLORS.blue, COLORS.cyan, COLORS.purple, COLORS.green,
    COLORS.yellow, COLORS.orange, COLORS.red,
    'rgba(236, 72, 153, 1)', 'rgba(14, 165, 233, 1)', 'rgba(168, 162, 158, 1)'
];


// ─── API Helpers ─────────────────────────────────────────────

async function fetchJSON(url) {
    try {
        const response = await fetch(`${API_BASE}${url}`);
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return await response.json();
    } catch (error) {
        console.error(`Failed to fetch ${url}:`, error);
        return null;
    }
}


// ─── Toast Notification ──────────────────────────────────────

function showToast(message, duration = 3000) {
    const toast = document.getElementById('toast');
    const toastMsg = document.getElementById('toastMsg');
    toastMsg.textContent = message;
    toast.classList.add('show');
    setTimeout(() => toast.classList.remove('show'), duration);
}


// ─── Update Stats Cards ─────────────────────────────────────

function updateStats(stats) {
    if (!stats) return;

    animateValue('totalLogs', stats.total_logs);
    animateValue('totalAlerts', stats.total_alerts);
    animateValue('uniqueIps', stats.total_unique_ips);

    // Determine threat level
    const threatEl = document.getElementById('threatLevel');
    if (stats.total_alerts === 0) {
        threatEl.textContent = 'Low';
        threatEl.style.color = '#34d399';
    } else if (stats.total_alerts <= 3) {
        threatEl.textContent = 'Medium';
        threatEl.style.color = '#fbbf24';
    } else if (stats.total_alerts <= 7) {
        threatEl.textContent = 'High';
        threatEl.style.color = '#fb923c';
    } else {
        threatEl.textContent = 'Critical';
        threatEl.style.color = '#f87171';
    }
}

function animateValue(elementId, targetValue) {
    const el = document.getElementById(elementId);
    const start = parseInt(el.textContent) || 0;
    const duration = 800;
    const startTime = performance.now();

    function update(currentTime) {
        const elapsed = currentTime - startTime;
        const progress = Math.min(elapsed / duration, 1);
        // Ease out cubic
        const eased = 1 - Math.pow(1 - progress, 3);
        const current = Math.round(start + (targetValue - start) * eased);
        el.textContent = current;
        if (progress < 1) requestAnimationFrame(update);
    }

    requestAnimationFrame(update);
}


// ─── Traffic Chart (Line) ────────────────────────────────────

function renderTrafficChart(requestsPerHour) {
    const ctx = document.getElementById('trafficChart').getContext('2d');

    // Sort hours chronologically
    const entries = Object.entries(requestsPerHour || {}).reverse();
    const labels = entries.map(([hour]) => hour);
    const data = entries.map(([, count]) => count);

    if (trafficChart) trafficChart.destroy();

    trafficChart = new Chart(ctx, {
        type: 'line',
        data: {
            labels,
            datasets: [{
                label: 'Requests',
                data,
                borderColor: COLORS.blue,
                backgroundColor: createGradient(ctx, COLORS.blue, COLORS.blueAlpha),
                borderWidth: 2.5,
                fill: true,
                tension: 0.4,
                pointRadius: 3,
                pointBackgroundColor: COLORS.blue,
                pointHoverRadius: 6,
                pointHoverBackgroundColor: '#fff',
                pointHoverBorderColor: COLORS.blue,
                pointHoverBorderWidth: 3,
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            interaction: { intersect: false, mode: 'index' },
            plugins: {
                legend: { display: false },
                tooltip: {
                    backgroundColor: 'rgba(17, 24, 39, 0.95)',
                    borderColor: 'rgba(99, 102, 241, 0.3)',
                    borderWidth: 1,
                    padding: 12,
                    titleFont: { weight: '600' },
                }
            },
            scales: {
                x: {
                    grid: { color: 'rgba(75, 85, 99, 0.15)' },
                    ticks: { maxRotation: 45, font: { size: 11 } }
                },
                y: {
                    grid: { color: 'rgba(75, 85, 99, 0.15)' },
                    beginAtZero: true,
                    ticks: { font: { size: 11 } }
                }
            }
        }
    });
}

function createGradient(ctx, colorTop, colorBottom) {
    const gradient = ctx.createLinearGradient(0, 0, 0, 280);
    gradient.addColorStop(0, colorTop.replace('1)', '0.3)'));
    gradient.addColorStop(1, colorBottom.replace('0.2)', '0.02)'));
    return gradient;
}


// ─── Top IPs Chart (Horizontal Bar) ──────────────────────────

function renderTopIpsChart(topIps) {
    const ctx = document.getElementById('topIpsChart').getContext('2d');

    const labels = (topIps || []).map(ip => ip.ip_address);
    const data = (topIps || []).map(ip => ip.request_count);

    if (topIpsChart) topIpsChart.destroy();

    topIpsChart = new Chart(ctx, {
        type: 'bar',
        data: {
            labels,
            datasets: [{
                label: 'Requests',
                data,
                backgroundColor: BAR_COLORS.slice(0, labels.length).map(c => c.replace('1)', '0.7)')),
                borderColor: BAR_COLORS.slice(0, labels.length),
                borderWidth: 1.5,
                borderRadius: 6,
                borderSkipped: false,
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            indexAxis: 'y',
            plugins: {
                legend: { display: false },
                tooltip: {
                    backgroundColor: 'rgba(17, 24, 39, 0.95)',
                    borderColor: 'rgba(99, 102, 241, 0.3)',
                    borderWidth: 1,
                    padding: 12,
                }
            },
            scales: {
                x: {
                    grid: { color: 'rgba(75, 85, 99, 0.15)' },
                    beginAtZero: true,
                    ticks: { font: { size: 11 } }
                },
                y: {
                    grid: { display: false },
                    ticks: { font: { size: 11, weight: '500' } }
                }
            }
        }
    });
}


// ─── Alert Type Chart (Doughnut) ─────────────────────────────

function renderAlertTypeChart(alerts) {
    const ctx = document.getElementById('alertTypeChart').getContext('2d');

    // Count alerts by type
    const typeCounts = {};
    (alerts || []).forEach(a => {
        typeCounts[a.alert_type] = (typeCounts[a.alert_type] || 0) + 1;
    });

    const labels = Object.keys(typeCounts);
    const data = Object.values(typeCounts);
    const colors = [COLORS.red, COLORS.orange, COLORS.yellow, COLORS.purple, COLORS.cyan];

    if (alertTypeChart) alertTypeChart.destroy();

    if (labels.length === 0) {
        // Empty state
        alertTypeChart = new Chart(ctx, {
            type: 'doughnut',
            data: {
                labels: ['No Alerts'],
                datasets: [{ data: [1], backgroundColor: ['rgba(75, 85, 99, 0.2)'], borderWidth: 0 }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { position: 'bottom' } },
                cutout: '65%'
            }
        });
        return;
    }

    alertTypeChart = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels,
            datasets: [{
                data,
                backgroundColor: colors.slice(0, labels.length).map(c => c.replace('1)', '0.75)')),
                borderColor: colors.slice(0, labels.length),
                borderWidth: 2,
                hoverOffset: 8,
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: '65%',
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: { padding: 14, font: { size: 12 } }
                },
                tooltip: {
                    backgroundColor: 'rgba(17, 24, 39, 0.95)',
                    borderColor: 'rgba(99, 102, 241, 0.3)',
                    borderWidth: 1,
                    padding: 12,
                }
            }
        }
    });
}


// ─── Severity Chart (Polar Area) ─────────────────────────────

function renderSeverityChart(alerts) {
    const ctx = document.getElementById('severityChart').getContext('2d');

    const severityCounts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
    (alerts || []).forEach(a => {
        if (severityCounts.hasOwnProperty(a.severity)) {
            severityCounts[a.severity]++;
        }
    });

    const labels = Object.keys(severityCounts);
    const data = Object.values(severityCounts);
    const colors = [COLORS.red, COLORS.orange, COLORS.yellow, COLORS.green];

    if (severityChart) severityChart.destroy();

    severityChart = new Chart(ctx, {
        type: 'polarArea',
        data: {
            labels,
            datasets: [{
                data,
                backgroundColor: colors.map(c => c.replace('1)', '0.5)')),
                borderColor: colors,
                borderWidth: 2,
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: { padding: 14, font: { size: 12 } }
                },
                tooltip: {
                    backgroundColor: 'rgba(17, 24, 39, 0.95)',
                    borderColor: 'rgba(99, 102, 241, 0.3)',
                    borderWidth: 1,
                    padding: 12,
                }
            },
            scales: {
                r: {
                    grid: { color: 'rgba(75, 85, 99, 0.2)' },
                    ticks: { display: false },
                    beginAtZero: true,
                }
            }
        }
    });
}


// ─── Alerts Table ────────────────────────────────────────────

function renderAlertsTable(alerts) {
    const tbody = document.getElementById('alertsBody');
    const countEl = document.getElementById('alertCount');

    if (!alerts || alerts.length === 0) {
        tbody.innerHTML = `
            <tr class="empty-row">
                <td colspan="5">No alerts detected. Click "Simulate Attack" to generate sample data.</td>
            </tr>`;
        countEl.textContent = '0 alerts';
        return;
    }

    countEl.textContent = `${alerts.length} alert${alerts.length !== 1 ? 's' : ''}`;

    tbody.innerHTML = alerts.map(alert => `
        <tr>
            <td>${formatTimestamp(alert.timestamp)}</td>
            <td><code style="color: ${COLORS.cyan}; background: rgba(34,211,238,0.1); padding: 2px 8px; border-radius: 4px;">${alert.ip_address}</code></td>
            <td>${alert.alert_type}</td>
            <td><span class="severity-badge severity-${alert.severity.toLowerCase()}">${alert.severity}</span></td>
            <td style="max-width: 300px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">${alert.description || '—'}</td>
        </tr>
    `).join('');
}


// ─── IPs Table ───────────────────────────────────────────────

function renderIpsTable(topIps, alerts) {
    const tbody = document.getElementById('ipsBody');

    if (!topIps || topIps.length === 0) {
        tbody.innerHTML = `
            <tr class="empty-row">
                <td colspan="6">No IP data available yet.</td>
            </tr>`;
        return;
    }

    // Build set of alerted IPs
    const alertedIps = new Set((alerts || []).map(a => a.ip_address));

    tbody.innerHTML = topIps.map(ip => {
        let statusClass = 'ip-safe';
        let statusText = '✓ Normal';

        if (alertedIps.has(ip.ip_address)) {
            if (ip.failed_requests > 5) {
                statusClass = 'ip-malicious';
                statusText = '⚠ Malicious';
            } else {
                statusClass = 'ip-suspicious';
                statusText = '⚡ Suspicious';
            }
        }

        return `
            <tr>
                <td><code style="color: ${COLORS.cyan}; background: rgba(34,211,238,0.1); padding: 2px 8px; border-radius: 4px;">${ip.ip_address}</code></td>
                <td>${ip.request_count}</td>
                <td style="color: ${ip.failed_requests > 0 ? COLORS.red : COLORS.green}">${ip.failed_requests}</td>
                <td>${ip.unique_endpoints}</td>
                <td>${ip.avg_response_time} ms</td>
                <td><span class="ip-status ${statusClass}">${statusText}</span></td>
            </tr>
        `;
    }).join('');
}


// ─── Utility Functions ───────────────────────────────────────

function formatTimestamp(ts) {
    const date = new Date(ts);
    return date.toLocaleString('en-US', {
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit'
    });
}


// ─── Main Dashboard Refresh ─────────────────────────────────

async function refreshDashboard() {
    showToast('🔄 Refreshing dashboard...');

    const [stats, alerts] = await Promise.all([
        fetchJSON('/api/stats'),
        fetchJSON('/api/alerts')
    ]);

    if (stats) {
        updateStats(stats);
        renderTrafficChart(stats.requests_per_hour);
        renderTopIpsChart(stats.top_ips);
        renderIpsTable(stats.top_ips, alerts);
    }

    if (alerts) {
        renderAlertsTable(alerts);
        renderAlertTypeChart(alerts);
        renderSeverityChart(alerts);
    }

    showToast('✅ Dashboard updated successfully');
}


// ─── Simulation ──────────────────────────────────────────────

async function simulateAttack() {
    const btn = document.getElementById('simulateBtn');
    btn.disabled = true;
    btn.textContent = '⏳ Simulating...';
    showToast('⚡ Generating simulated attack data...');

    try {
        const response = await fetch(`${API_BASE}/api/simulate`, { method: 'POST' });
        const result = await response.json();

        showToast(
            `✅ Simulation complete! ${result.logs_created} logs created, ${result.alerts_generated} alerts generated`,
            4000
        );

        // Refresh dashboard after simulation
        await refreshDashboard();
    } catch (error) {
        showToast('❌ Simulation failed. Check console for details.');
        console.error('Simulation error:', error);
    } finally {
        btn.disabled = false;
        btn.textContent = '⚡ Simulate Attack';
    }
}


// ─── ML Analysis ─────────────────────────────────────────────

async function runAnalysis() {
    showToast('🧠 Running ML anomaly detection...');

    try {
        const response = await fetch(`${API_BASE}/api/analyze`, { method: 'POST' });
        const result = await response.json();

        const mlStatus = result.ml_results?.status || 'unknown';
        const anomalies = result.ml_results?.anomalies_detected || 0;

        showToast(
            `🧠 Analysis complete! ${result.rule_based_alerts} rule alerts, ${anomalies} ML anomalies detected`,
            4000
        );

        await refreshDashboard();
    } catch (error) {
        showToast('❌ Analysis failed. Check console for details.');
        console.error('Analysis error:', error);
    }
}


// ─── Initialize Dashboard ────────────────────────────────────

document.addEventListener('DOMContentLoaded', () => {
    refreshDashboard();

    // Auto-refresh every 30 seconds
    setInterval(refreshDashboard, 30000);
});
