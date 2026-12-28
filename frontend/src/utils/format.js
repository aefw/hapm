export function formatDate(dt) {
  if (!dt) return '-';
  const d = new Date(dt);
  if (isNaN(d)) return '-';
  return d.toLocaleDateString('id-ID', {
    day  : '2-digit', month: 'short', year: 'numeric',
    hour : '2-digit', minute: '2-digit',
  });
}

export function formatDateShort(dt) {
  if (!dt) return '-';
  const d = new Date(dt);
  if (isNaN(d)) return '-';
  return d.toLocaleDateString('id-ID', { day: '2-digit', month: 'short', year: 'numeric' });
}

export function timeAgo(dt) {
  if (!dt) return '-';
  const diff  = Date.now() - new Date(dt).getTime();
  const secs  = Math.floor(diff / 1000);
  if (secs < 60)   return `${secs}d yang lalu`;
  const mins  = Math.floor(secs / 60);
  if (mins < 60)   return `${mins}m yang lalu`;
  const hours = Math.floor(mins / 60);
  if (hours < 24)  return `${hours}j yang lalu`;
  return `${Math.floor(hours / 24)}h yang lalu`;
}

export function statusLabel(status) {
  const map = {
    online     : 'Online',
    offline    : 'Offline',
    unknown    : 'Unknown',
    pending    : 'Pending',
    running    : 'Running',
    success    : 'Success',
    failed     : 'Failed',
    rolled_back: 'Rolled Back',
    none       : 'None',
    terminate  : 'Terminate',
    passthrough: 'Passthrough',
  };
  return map[status] || status || '-';
}

export function roleLabel(role) {
  const map = {
    superadmin: 'Super Admin',
    admin     : 'Admin',
    operator  : 'Operator',
    viewer    : 'Viewer',
  };
  return map[role] || role || '-';
}

export function certDaysLeft(notAfter) {
  if (!notAfter) return null;
  const diff = new Date(notAfter) - Date.now();
  return Math.ceil(diff / (1000 * 60 * 60 * 24));
}

export function truncate(str, len = 40) {
  if (!str) return '-';
  return str.length > len ? str.slice(0, len) + '…' : str;
}

export function formatBytes(bytes) {
  if (!bytes) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return `${(bytes / Math.pow(1024, i)).toFixed(1)} ${units[i]}`;
}

export function formatNum(n) {
  if (n === undefined || n === null) return '0';
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000)     return `${(n / 1_000).toFixed(1)}K`;
  return String(n);
}
