// Number and time formatting shared by every page.

const nf = new Intl.NumberFormat("en-US");

export const fmtInt = (n: number | null | undefined) => (n == null ? "–" : nf.format(Math.round(n)));

export function fmtCompact(n: number | null | undefined): string {
  if (n == null) return "–";
  return new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 }).format(n);
}

/** Bytes in binary units (KiB = 1024 B), as file sizes are usually shown. */
export function fmtBytes(b: number | null | undefined): string {
  if (b == null) return "–";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (b >= 1024 && i < units.length - 1) {
    b /= 1024;
    i++;
  }
  return `${b.toFixed(i === 0 ? 0 : b < 10 ? 2 : 1)} ${units[i]}`;
}

/** Link speeds use DECIMAL units: 1 Mbit/s = 1,000,000 bit/s (networking convention). */
export function fmtBits(bps: number | null | undefined): string {
  if (bps == null) return "–";
  const units = ["bit/s", "kbit/s", "Mbit/s", "Gbit/s"];
  let i = 0;
  while (bps >= 1000 && i < units.length - 1) {
    bps /= 1000;
    i++;
  }
  return `${bps.toFixed(i === 0 || bps >= 100 ? 0 : bps >= 10 ? 1 : 2)} ${units[i]}`;
}

export const fmtPct = (x: number | null | undefined, digits = 0) =>
  x == null ? "–" : `${(x * 100).toFixed(digits)}%`;

export function fmtTime(ts: number | null | undefined, withDate = false): string {
  if (ts == null) return "–";
  const d = new Date(ts * 1000);
  const time = d.toLocaleTimeString("en-GB", { hour12: false });
  return withDate ? `${d.toLocaleDateString("en-GB", { day: "numeric", month: "short" })}, ${time}` : time;
}

export function fmtDuration(s: number | null | undefined): string {
  if (s == null) return "–";
  if (s === 0) return "0 s";
  if (s < 0.001) return `${Math.round(s * 1e6)} µs`;
  if (s < 1) return `${(s * 1000).toFixed(s < 0.01 ? 2 : 0)} ms`;
  if (s < 60) return `${s.toFixed(1)} s`;
  const m = Math.floor(s / 60);
  return m < 60 ? `${m} min ${Math.round(s % 60)} s` : `${Math.floor(m / 60)} h ${m % 60} min`;
}

/** "10.0.0.5:443", with IPv6 addresses in brackets ([2001:db8::1]:443) as in URLs. */
export function endpoint(ip: string | null | undefined, port?: number | null): string {
  if (!ip) return "*";
  const host = ip.includes(":") ? `[${ip}]` : ip;
  return port == null ? host : `${host}:${port}`;
}

/** Well-known ports (IANA), to show "443 HTTPS" instead of a bare number. */
export const SERVICES: Record<number, string> = {
  20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
  80: "HTTP", 110: "POP3", 123: "NTP", 137: "NetBIOS", 139: "NetBIOS", 143: "IMAP", 161: "SNMP",
  389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 587: "SMTP", 993: "IMAPS", 995: "POP3S",
  1900: "SSDP", 3306: "MySQL", 3389: "RDP", 5353: "mDNS", 5432: "PostgreSQL", 8080: "HTTP-alt", 8443: "HTTPS-alt",
};
