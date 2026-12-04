async function refreshStatus() {
    const refreshStatus = document.getElementById('dashboard-refresh-status');
    try {
        const response = await fetch('/api/status', { cache: 'no-store' });
        if (!response.ok) {
            throw new Error(`Status request failed (${response.status})`);
        }
        const data = await response.json();
        const counts = data.counts;
        const setText = (id, value, fallback = '0') => {
            const element = document.getElementById(id);
            if (element) element.textContent = value == null ? fallback : value;
        };
        const setPill = (id, running, runningText = 'Running') => {
            const element = document.getElementById(id);
            if (!element) return;
            element.textContent = running ? runningText : 'Stopped';
            element.classList.toggle('green', running);
            element.classList.toggle('gray', !running);
        };

        setText('total-devices', counts.total_devices);
        setText('total-alerts', counts.total_alerts);
        setText('high-alerts', counts.high_alerts);
        setText('new-alerts', counts.new_alerts);
        setText('total-dns-today', counts.total_dns_queries_today);
        setText('top-domain-today', counts.top_domain_today || '-', '-');
        setText('monitor-packets', data.state.packets_seen);
        setText('monitor-last-error', data.state.last_error || 'None', 'None');
        setText('dns-monitor-packets', data.dns_state.packets_seen);
        setText('dns-monitor-queries', data.dns_state.queries_saved);
        setText('dns-monitor-last-error', data.dns_state.last_error || 'None', 'None');
        setText('dns-server-last-error', data.dns_server_state.last_error || 'None', 'None');
        setPill('monitor-status', data.state.running);
        setPill('dns-monitor-status', data.dns_state.running);
        setPill('dns-server-status', data.dns_server_state.status === 'Running');

        const startMonitorForm = document.getElementById('startMonitorForm');
        const stopMonitorForm = document.getElementById('stopMonitorForm');
        if (startMonitorForm) startMonitorForm.hidden = Boolean(data.state.running);
        if (stopMonitorForm) stopMonitorForm.hidden = !data.state.running;

        if (window.dashboardCharts) {
            const dnsChart = window.dashboardCharts.dnsTrendChart;
            dnsChart.data.labels = counts.dns_trend_labels;
            dnsChart.data.datasets[0].data = counts.dns_trend_values;
            dnsChart.update('none');

            const alertChart = window.dashboardCharts.alertPieChart;
            alertChart.data.labels = counts.alert_severity_labels;
            alertChart.data.datasets[0].data = counts.alert_severity_values;
            alertChart.update('none');
        }

        if (refreshStatus) {
            refreshStatus.textContent = `Live updates · ${new Date().toLocaleTimeString()}`;
        }
    } catch (error) {
        if (refreshStatus) refreshStatus.textContent = 'Live updates unavailable; retrying…';
    }
}

document.querySelectorAll('form[data-confirm]').forEach((form) => {
    form.addEventListener('submit', (event) => {
        const message = form.getAttribute('data-confirm');
        if (message && !window.confirm(message)) {
            event.preventDefault();
        }
    });
});

if (document.getElementById('dashboard-refresh-status')) {
    refreshStatus();
    setInterval(refreshStatus, 5000);
}

function toggleTheme() {
    const html = document.documentElement;
    const current = html.getAttribute('data-theme') || 'light';
    const newTheme = current === 'dark' ? 'light' : 'dark';
    html.setAttribute('data-theme', newTheme);
    localStorage.setItem('theme', newTheme);
}

document.addEventListener('DOMContentLoaded', () => {
    const saved = localStorage.getItem('theme');
    if (saved) document.documentElement.setAttribute('data-theme', saved);
});
