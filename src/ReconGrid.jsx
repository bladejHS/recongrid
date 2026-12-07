import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Archive,
  AtSign,
  Bitcoin,
  Check,
  ClipboardCopy,
  Code2,
  Crosshair,
  ExternalLink,
  Eye,
  Fingerprint,
  Globe2,
  Hash,
  Layers,
  Link2,
  MapPin,
  Phone,
  Plus,
  Radar,
  Satellite,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  User,
  Wifi,
  X,
} from 'lucide-react';

/* ───────────────────────── target detection ───────────────────────── */

const KIND_META = {
  email: { label: 'Email', icon: AtSign },
  username: { label: 'Username', icon: User },
  domain: { label: 'Domeniu', icon: Globe2 },
  ip: { label: 'IP', icon: Server },
  phone: { label: 'Telefon', icon: Phone },
  hash: { label: 'Hash', icon: Hash },
  crypto: { label: 'Crypto', icon: Bitcoin },
  coords: { label: 'Coordonate', icon: MapPin },
  wifi: { label: 'Wi-Fi BSSID', icon: Wifi },
  name: { label: 'Nume / Text', icon: User },
};

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const IPV6 = /^(([0-9a-f]{1,4}:){1,7}[0-9a-f]{0,4}|::([0-9a-f]{1,4}:){0,6}[0-9a-f]{0,4})$/i;
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const MAC = /^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i;
const ETH = /^0x[a-f0-9]{40}$/i;
const BTC = /^(bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$/;
const HASH = /^([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|[a-f0-9]{128})$/i;
const PHONE = /^\+?[\d\s().-]{7,22}$/;
const DOMAIN = /^(?!-)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$/i;
const USERNAME = /^[a-z0-9._-]{2,40}$/i;
const COORDS = /^(-?\d{1,2}(?:\.\d+)?)\s*[,;\s]\s*(-?\d{1,3}(?:\.\d+)?)$/;

function stripUrl(value) {
  return value.replace(/^[a-z]+:\/\//i, '').replace(/^www\./i, '').split(/[/?#]/)[0];
}

function parseCoords(value) {
  const match = COORDS.exec(value.trim());
  if (!match) return null;
  const lat = Number(match[1]);
  const lon = Number(match[2]);
  if (Math.abs(lat) > 90 || Math.abs(lon) > 180) return null;
  return { lat, lon };
}

function detectKind(raw) {
  const value = raw.trim();
  if (!value) return null;
  if (EMAIL.test(value)) return 'email';
  if (parseCoords(value)) return 'coords';
  if (IPV4.test(value)) return 'ip';
  if (value.includes(':') && (value.match(/:/g) || []).length >= 2 && IPV6.test(value)) return 'ip';
  if (MAC.test(value)) return 'wifi';
  if (ETH.test(value) || BTC.test(value)) return 'crypto';
  if (HASH.test(value)) return 'hash';
  const digits = value.replace(/\D/g, '');
  if (PHONE.test(value) && digits.length >= 7 && digits.length <= 15) return 'phone';
  if (DOMAIN.test(stripUrl(value))) return 'domain';
  if (USERNAME.test(value)) return 'username';
  return 'name';
}

function normalizeFor(kind, raw) {
  const value = raw.trim();
  if (kind === 'domain') return stripUrl(value).toLowerCase();
  if (kind === 'phone') return (value.startsWith('+') ? '+' : '') + value.replace(/\D/g, '');
  if (kind === 'username') return value.replace(/^@/, '');
  return value;
}

const enc = encodeURIComponent;

/* ───────────────────────── intelligence catalogue ───────────────────────── */

const BADGES = {
  PASSIVE: { label: 'PASSIVE', className: 'text-[#10B981] border-[#10B981]/40 bg-[#10B981]/10' },
  'LEAK-INTEL': { label: 'LEAK-INTEL', className: 'text-[#F59E0B] border-[#F59E0B]/40 bg-[#F59E0B]/10' },
  ENTERPRISE: { label: 'ENTERPRISE', className: 'text-[#A855F7] border-[#A855F7]/40 bg-[#A855F7]/10' },
  'ACTIVE-TRAP': { label: 'ACTIVE-TRAP', className: 'text-[#EF4444] border-[#EF4444]/40 bg-[#EF4444]/10' },
  CUSTOM: { label: 'LOCAL', className: 'text-[#38BDF8] border-[#38BDF8]/40 bg-[#38BDF8]/10' },
};

const MODULES = [
  { id: 'identity', title: 'Identity & Account Recon', subtitle: 'Află cine e în spatele unui email, nume de utilizator sau telefon', icon: User },
  { id: 'breach', title: 'Breach, Stealer Logs & Threat Intel', subtitle: 'Verifică dacă date sau parole au fost furate și publicate', icon: ShieldAlert },
  { id: 'infra', title: 'Infrastructure & Code Recon', subtitle: 'Ce servere, aparate și fișiere are un site expuse pe internet', icon: Server },
  { id: 'geoint', title: 'GEOINT & Tracking Fizic', subtitle: 'Hărți, sateliți, avioane, nave și rețele Wi-Fi', icon: Satellite },
  { id: 'visual', title: 'Visual Forensics & Arhive', subtitle: 'Poze (de unde vin, dacă sunt editate) și site-uri vechi', icon: Eye },
  { id: 'finint', title: 'FININT & Blockchain', subtitle: 'Urmărește bani crypto și află informații despre firme', icon: Bitcoin },
  { id: 'counter', title: 'Active Traps & Counter-OSINT', subtitle: 'Capcane pentru curioși și teste ca să vezi cât ești de expus tu', icon: Fingerprint },
  { id: 'dorks', title: 'Google Dorks Generator', subtitle: 'Căutări Google gata făcute care găsesc fișiere ascunse', icon: Code2 },
];

const TOOLS = [
  // 1. Identity & Account Recon
  {
    id: 'osintframework', module: 'identity', name: 'OSINT Framework', url: 'https://osintframework.com/', badge: 'PASSIVE',
    description: 'Un „cuprins” uriaș cu sute de site-uri de căutare, împărțite pe teme. Bun ca punct de plecare când nu știi unde să cauți.', accepts: [],
  },
  {
    id: 'epieos', module: 'identity', name: 'Epieos', url: 'https://epieos.com/', badge: 'PASSIVE',
    description: 'Scrii un email sau un telefon și afli ce conturi are persoana (Google, Skype etc.) și uneori numele sau poza. Persoana nu primește nicio notificare.', accepts: ['email', 'phone'],
  },
  {
    id: 'osintindustries', module: 'identity', name: 'OSINT Industries', url: 'https://www.osint.industries/', badge: 'ENTERPRISE',
    description: 'Scrii un email, un telefon sau un username și îți arată pe ce site-uri și aplicații există cont cu el. Varianta completă e cu plată.', accepts: ['email', 'phone', 'crypto', 'username'],
  },
  {
    id: 'whatsmyname', module: 'identity', name: 'WhatsMyName', url: 'https://whatsmyname.app/', badge: 'PASSIVE',
    description: 'Scrii un nume de utilizator (ex. „andrei99”) și îți arată pe care din sute de site-uri există un cont cu exact acel nume.', accepts: ['username'],
    link: (t) => `https://whatsmyname.app/?q=${enc(t)}`,
  },
  {
    id: 'namechk', module: 'identity', name: 'Namechk', url: 'https://namechk.com/', badge: 'PASSIVE',
    description: 'Verifică rapid dacă un nume de utilizator e deja folosit pe rețelele sociale cunoscute.', accepts: ['username'],
  },
  {
    id: 'truecaller', module: 'identity', name: 'Truecaller Web', url: 'https://www.truecaller.com/', badge: 'PASSIVE',
    description: 'Afli numele cui îi aparține un număr de telefon. Trebuie să fii logat cu un cont.', accepts: ['phone'],
  },

  // 2. Breach, Stealer Logs & Threat Intelligence
  {
    id: 'intelx', module: 'breach', name: 'Intelligence X', url: 'https://intelx.io/', badge: 'LEAK-INTEL',
    description: 'Motor de căutare în date scurse de pe internet: baze de date furate, texte postate anonim, site-uri vechi. Vezi dacă un email sau un site a apărut în astfel de scurgeri.', accepts: ['email', 'domain', 'ip', 'phone', 'username', 'hash', 'crypto', 'name'],
    link: (t) => `https://intelx.io/?s=${enc(t)}`,
  },
  {
    id: 'hudsonrock', module: 'breach', name: 'Hudson Rock (Cavalier)', url: 'https://www.hudsonrock.com/threat-intelligence-cybercrime-tools', badge: 'LEAK-INTEL',
    description: 'Verifică dacă un email sau un site apare în date furate de viruși de pe calculatoare infectate (parole salvate în browser, sesiuni de logare).', accepts: ['email', 'domain', 'username'],
  },
  {
    id: 'hibp', module: 'breach', name: 'Have I Been Pwned', url: 'https://haveibeenpwned.com/', badge: 'LEAK-INTEL',
    description: 'Scrii emailul tău și afli în ce site-uri sparte de hackeri a apărut. Dacă apare, schimbă-ți parola acolo. Gratuit și sigur.', accepts: ['email'],
  },
  {
    id: 'dehashed', module: 'breach', name: 'DeHashed', url: 'https://dehashed.com/', badge: 'LEAK-INTEL',
    description: 'Caută în baze de date furate după email, nume, telefon sau IP și arată ce informații au fost expuse. Rezultatele complete sunt cu plată.', accepts: ['email', 'domain', 'ip', 'phone', 'username', 'hash', 'name'],
    link: (t) => `https://dehashed.com/search?query=${enc(t)}`,
  },
  {
    id: 'opencti', module: 'breach', name: 'OpenCTI', url: 'https://www.opencti.io/', badge: 'ENTERPRISE',
    description: 'Program profesional pentru echipe de securitate, în care strângi și legi informații despre atacuri. Îl instalezi pe serverul tău; nu e pentru uz zilnic.', accepts: [],
  },
  {
    id: 'sociallinks', module: 'breach', name: 'Social Links / ShadowDragon', url: 'https://sociallinks.io/', badge: 'ENTERPRISE',
    description: 'Programe profesionale (cu plată) care desenează legăturile dintre persoane, conturi și firme. Folosite de companii și anchetatori.', accepts: [],
  },

  // 3. Infrastructure, Exposed DBs & Code Recon
  {
    id: 'shodan', module: 'infra', name: 'Shodan', url: 'https://www.shodan.io/', badge: 'PASSIVE',
    description: 'Un Google pentru aparate conectate la internet: camere video, routere, servere. Scrii un IP sau un site și vezi ce aparate și „uși” deschise are.', accepts: ['ip', 'domain', 'name'],
    link: (t, kind) => (kind === 'ip' ? `https://www.shodan.io/host/${enc(t)}` : `https://www.shodan.io/search?query=${enc(t)}`),
  },
  {
    id: 'censys', module: 'infra', name: 'Censys Search', url: 'https://search.censys.io/', badge: 'PASSIVE',
    description: 'Asemănător cu Shodan: arată ce servere și certificate de securitate are un site sau un IP.', accepts: ['ip', 'domain', 'name'],
    link: (t) => `https://search.censys.io/search?resource=hosts&q=${enc(t)}`,
  },
  {
    id: 'leakix', module: 'infra', name: 'leakIX', url: 'https://leakix.net/', badge: 'LEAK-INTEL',
    description: 'Găsește servere și baze de date lăsate deschise din greșeală pe internet, pe care le poate vedea oricine.', accepts: ['ip', 'domain'],
    link: (t) => `https://leakix.net/search?q=${enc(t)}`,
  },
  {
    id: 'onyphe', module: 'infra', name: 'ONYPHE', url: 'https://search.onyphe.io/', badge: 'PASSIVE',
    description: 'Arată ce servicii are deschise pe internet un IP sau un site și dacă au probleme de securitate cunoscute.', accepts: ['ip', 'domain'],
  },
  {
    id: 'crtsh', module: 'infra', name: 'crt.sh', url: 'https://crt.sh/', badge: 'PASSIVE',
    description: 'Scrii un site și vezi toate „sub-site-urile” lui (ex. mail.site.ro, admin.site.ro), din certificatele de securitate publice.', accepts: ['domain'],
    link: (t) => `https://crt.sh/?q=${enc(`%.${t}`)}`,
  },
  {
    id: 'securitytrails', module: 'infra', name: 'SecurityTrails', url: 'https://securitytrails.com/', badge: 'PASSIVE',
    description: 'Istoricul unui site: pe ce servere a stat de-a lungul timpului și cum s-au schimbat setările lui.', accepts: ['domain'],
    link: (t) => `https://securitytrails.com/domain/${enc(t)}/dns`,
  },
  {
    id: 'grepapp', module: 'infra', name: 'grep.app', url: 'https://grep.app/', badge: 'PASSIVE',
    description: 'Caută un text în milioane de proiecte de programare publice. Util ca să vezi dacă cineva a publicat din greșeală parole sau chei.', accepts: ['domain', 'email', 'username', 'ip', 'hash', 'name'],
    link: (t) => `https://grep.app/search?q=${enc(t)}`,
  },
  {
    id: 'sourcegraph', module: 'infra', name: 'Sourcegraph', url: 'https://sourcegraph.com/search', badge: 'PASSIVE',
    description: 'Tot căutare în cod public, cu opțiuni mai avansate decât grep.app.', accepts: ['domain', 'email', 'username', 'ip', 'hash', 'name'],
    link: (t) => `https://sourcegraph.com/search?q=${enc(t)}`,
  },

  // 4. GEOINT
  {
    id: 'adsbx', module: 'geoint', name: 'ADS-B Exchange', url: 'https://globe.adsbexchange.com/', badge: 'PASSIVE',
    description: 'Hartă live cu avioanele din aer, inclusiv cele private sau guvernamentale pe care alte site-uri le ascund.', accepts: ['coords'],
    link: (t, kind) => {
      const c = kind === 'coords' ? parseCoords(t) : null;
      return c ? `https://globe.adsbexchange.com/?lat=${c.lat}&lon=${c.lon}&zoom=10` : null;
    },
  },
  {
    id: 'marinetraffic', module: 'geoint', name: 'MarineTraffic', url: 'https://www.marinetraffic.com/', badge: 'PASSIVE',
    description: 'Hartă live cu navele și iahturile de pe mări: unde sunt, încotro merg, de unde vin.', accepts: ['coords', 'name'],
  },
  {
    id: 'eobrowser', module: 'geoint', name: 'Sentinel Hub EO Browser', url: 'https://apps.sentinel-hub.com/eo-browser/', badge: 'PASSIVE',
    description: 'Poze recente din satelit ale oricărui loc de pe Pământ. Poți compara cum arăta locul în date diferite.', accepts: ['coords'],
    link: (t, kind) => {
      const c = kind === 'coords' ? parseCoords(t) : null;
      return c ? `https://apps.sentinel-hub.com/eo-browser/?zoom=14&lat=${c.lat}&lng=${c.lon}` : null;
    },
  },
  {
    id: 'suncalc', module: 'geoint', name: 'SunCalc', url: 'https://www.suncalc.org/', badge: 'PASSIVE',
    description: 'Arată unde e soarele la orice oră și în orice loc. După umbrele dintr-o poză poți ghici la ce oră a fost făcută.', accepts: ['coords'],
    link: (t, kind) => {
      const c = kind === 'coords' ? parseCoords(t) : null;
      return c ? `https://www.suncalc.org/#/${c.lat},${c.lon},17/null/null/null/null` : null;
    },
  },
  {
    id: 'wigle', module: 'geoint', name: 'WiGLE.net', url: 'https://wigle.net/', badge: 'PASSIVE',
    description: 'Hartă cu rețelele Wi-Fi din lume. Scrii numele sau adresa unei rețele Wi-Fi și vezi unde a fost văzută.', accepts: ['wifi', 'coords', 'name'],
  },
  {
    id: 'geospy', module: 'geoint', name: 'GeoSpy', url: 'https://geospy.ai/', badge: 'ENTERPRISE',
    description: 'Încarci o poză și inteligența artificială încearcă să ghicească unde a fost făcută.', accepts: [],
  },

  // 5. Visual Forensics & Web Archives
  {
    id: 'wayback', module: 'visual', name: 'Wayback Machine', url: 'https://web.archive.org/', badge: 'PASSIVE',
    description: 'Arhiva internetului: vezi cum arăta un site acum luni sau ani, inclusiv pagini care între timp au fost șterse.', accepts: ['domain'],
    link: (t) => `https://web.archive.org/web/*/${t}*`,
  },
  {
    id: 'yandex', module: 'visual', name: 'Yandex Images', url: 'https://yandex.com/images/', badge: 'PASSIVE',
    description: 'Încarci o poză și găsește unde mai apare pe internet sau poze asemănătoare. Adesea mai bun decât Google la asta.', accepts: ['name'],
    link: (t, kind) => (kind === 'name' ? `https://yandex.com/images/search?text=${enc(t)}` : null),
  },
  {
    id: 'pimeyes', module: 'visual', name: 'PimEyes', url: 'https://pimeyes.com/', badge: 'ENTERPRISE',
    description: 'Încarci poza unei fețe și găsește alte poze cu aceeași persoană pe internet. Util ca să vezi unde apar pozele tale.', accepts: [],
  },
  {
    id: 'fotoforensics', module: 'visual', name: 'FotoForensics', url: 'https://fotoforensics.com/', badge: 'PASSIVE',
    description: 'Încarci o poză și te ajută să vezi dacă a fost editată (Photoshop) sau dacă păstrează informații ascunse.', accepts: [],
  },

  // 6. FININT & Blockchain
  {
    id: 'arkham', module: 'finint', name: 'Arkham Intelligence', url: 'https://platform.arkhamintelligence.com/', badge: 'ENTERPRISE',
    description: 'Scrii adresa unui portofel crypto și vezi cui îi aparține (dacă se știe) și unde au mers banii.', accepts: ['crypto'],
    link: (t, kind) => (kind === 'crypto' ? `https://platform.arkhamintelligence.com/explorer/address/${enc(t)}` : null),
  },
  {
    id: 'breadcrumbs', module: 'finint', name: 'Breadcrumbs', url: 'https://www.breadcrumbs.app/', badge: 'PASSIVE',
    description: 'Desenează ca o hartă drumul banilor dintre portofele crypto, ca să urmărești ușor tranzacțiile.', accepts: ['crypto'],
  },
  {
    id: 'opencorporates', module: 'finint', name: 'OpenCorporates', url: 'https://opencorporates.com/', badge: 'PASSIVE',
    description: 'Bază de date cu firme din toată lumea: cine sunt administratorii, unde sunt înregistrate, din ce an există.', accepts: ['name', 'domain', 'username'],
    link: (t) => `https://opencorporates.com/companies?q=${enc(t)}`,
  },

  // 7. Active Traps & Counter-OSINT
  {
    id: 'canarytokens', module: 'counter', name: 'Canary Tokens', url: 'https://canarytokens.org/generate', badge: 'ACTIVE-TRAP',
    description: 'Creezi un link sau un fișier „capcană”. Când îl deschide cineva, primești email cu ora și IP-ul lui. Util ca să afli cine îți umblă prin fișiere.', accepts: [],
  },
  {
    id: 'browserleaks', module: 'counter', name: 'BrowserLeaks', url: 'https://browserleaks.com/', badge: 'PASSIVE',
    description: 'Testează browserul tău și îți arată ce informații dezvăluie site-urilor: IP-ul real, placa video, fonturile, locația.', accepts: [],
  },
  {
    id: 'coveryourtracks', module: 'counter', name: 'Cover Your Tracks (EFF)', url: 'https://coveryourtracks.eff.org/', badge: 'PASSIVE',
    description: 'Test făcut de o organizație pentru drepturi digitale (EFF): îți spune cât de ușor poți fi urmărit pe internet și dacă browserul te protejează.', accepts: [],
  },
];

const OPSEC_FILTERS = [
  { id: 'all', label: 'Toate' },
  { id: 'PASSIVE', label: 'Sigure (nu alertează pe nimeni)' },
  { id: 'LEAK-INTEL', label: 'Date furate / scurgeri' },
  { id: 'ENTERPRISE', label: 'Profesionale / cu plată' },
];

/* ───────────────────────── Google dorks ───────────────────────── */

function buildDorks(raw) {
  const value = raw.trim();
  if (!value) return [];
  const domain = stripUrl(value).toLowerCase();
  if (DOMAIN.test(domain)) {
    return [
      { title: 'Documente confidențiale', query: `site:${domain} (filetype:pdf OR filetype:xlsx OR filetype:docx OR filetype:csv)` },
      { title: 'Directoare listate', query: `site:${domain} intitle:"index of"` },
      { title: 'Mențiuni pe Pastebin / GitHub', query: `(site:pastebin.com OR site:github.com) "${domain}"` },
      { title: 'Fișiere .env și configurații', query: `site:${domain} (ext:env OR ext:ini OR ext:cfg OR ext:conf OR ext:yml)` },
      { title: 'Backup-uri și dump-uri SQL', query: `site:${domain} (ext:bak OR ext:old OR ext:backup OR ext:sql OR ext:zip OR ext:tar)` },
      { title: 'Fișiere jurnal', query: `site:${domain} (ext:log OR ext:txt) ("error" OR "warning")` },
      { title: 'Panouri de autentificare', query: `site:${domain} (inurl:login OR inurl:admin OR inurl:portal OR inurl:dashboard)` },
      { title: 'Subdomenii indexate', query: `site:*.${domain} -site:www.${domain}` },
      { title: 'Adrese de email publice', query: `"@${domain}" -site:${domain}` },
      { title: 'Documente partajate în cloud', query: `(site:docs.google.com OR site:drive.google.com OR site:trello.com OR site:notion.site) "${domain}"` },
      { title: 'Bucket-uri de stocare expuse', query: `(site:s3.amazonaws.com OR site:blob.core.windows.net OR site:storage.googleapis.com) "${domain}"` },
      { title: 'Marcaje „confidențial”', query: `site:${domain} ("confidential" OR "internal use only" OR "do not distribute")` },
      { title: 'Componente WordPress', query: `site:${domain} (inurl:wp-content OR inurl:wp-admin OR inurl:wp-json)` },
      { title: 'Erori de server expuse', query: `site:${domain} ("sql syntax" OR "stack trace" OR "fatal error")` },
    ];
  }
  const quoted = `"${value.replace(/"/g, '')}"`;
  return [
    { title: 'Profiluri profesionale', query: `${quoted} (site:linkedin.com OR site:xing.com)` },
    { title: 'Rețele sociale', query: `${quoted} (site:facebook.com OR site:instagram.com OR site:x.com OR site:tiktok.com)` },
    { title: 'Documente care menționează ținta', query: `${quoted} (filetype:pdf OR filetype:docx OR filetype:xlsx)` },
    { title: 'Mențiuni pe Pastebin / GitHub', query: `${quoted} (site:pastebin.com OR site:github.com OR site:gist.github.com)` },
    { title: 'Forumuri și comunități', query: `${quoted} (site:reddit.com OR inurl:forum OR inurl:thread)` },
    { title: 'Registre și firme', query: `${quoted} (site:opencorporates.com OR site:listafirme.ro OR site:termene.ro)` },
    { title: 'Presă și știri', query: `${quoted} (intitle:news OR inurl:stiri OR inurl:article)` },
    { title: 'CV-uri publice', query: `${quoted} (intitle:cv OR intitle:resume OR inurl:cv)` },
    { title: 'Imagini și galerii', query: `${quoted} (site:flickr.com OR site:pinterest.com OR site:imgur.com)` },
    { title: 'Documente partajate în cloud', query: `${quoted} (site:docs.google.com OR site:drive.google.com OR site:trello.com)` },
    { title: 'Contacte publice', query: `${quoted} ("email" OR "telefon" OR "contact")` },
  ];
}

const googleUrl = (query) => `https://www.google.com/search?q=${enc(query)}`;

/* ───────────────────────── clipboard with auto-wipe ───────────────────────── */

const CLIPBOARD_TTL_SECONDS = 15;

function useSecureClipboard() {
  const [secondsLeft, setSecondsLeft] = useState(0);
  const [lastError, setLastError] = useState('');
  const timerRef = useRef(null);
  const pendingWipeRef = useRef(false);

  const wipe = useCallback(async () => {
    try {
      await navigator.clipboard.writeText('');
      pendingWipeRef.current = false;
      setLastError('');
    } catch {
      // the browser refuses clipboard writes while the tab is unfocused; retry when it regains focus
      pendingWipeRef.current = true;
    }
  }, []);

  const stopTimer = useCallback(() => {
    if (timerRef.current) {
      clearInterval(timerRef.current);
      timerRef.current = null;
    }
  }, []);

  const copy = useCallback(async (text) => {
    try {
      await navigator.clipboard.writeText(text);
      setLastError('');
    } catch {
      setLastError('Browserul a blocat accesul la clipboard.');
      return false;
    }
    stopTimer();
    setSecondsLeft(CLIPBOARD_TTL_SECONDS);
    timerRef.current = setInterval(() => {
      setSecondsLeft((s) => {
        if (s <= 1) {
          stopTimer();
          wipe();
          return 0;
        }
        return s - 1;
      });
    }, 1000);
    return true;
  }, [stopTimer, wipe]);

  const wipeNow = useCallback(async () => {
    stopTimer();
    setSecondsLeft(0);
    await wipe();
  }, [stopTimer, wipe]);

  useEffect(() => {
    const onFocus = () => {
      if (pendingWipeRef.current) wipe();
    };
    window.addEventListener('focus', onFocus);
    document.addEventListener('visibilitychange', onFocus);
    return () => {
      window.removeEventListener('focus', onFocus);
      document.removeEventListener('visibilitychange', onFocus);
      stopTimer();
    };
  }, [wipe, stopTimer]);

  return { copy, wipeNow, secondsLeft, lastError };
}

/* ───────────────────────── small UI pieces ───────────────────────── */

function Badge({ type }) {
  const badge = BADGES[type];
  return (
    <span className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold tracking-wider ${badge.className}`}>
      {badge.label}
    </span>
  );
}

function KindChip({ kind }) {
  if (!kind) return null;
  const meta = KIND_META[kind];
  const Icon = meta.icon;
  return (
    <span className="inline-flex items-center gap-1.5 rounded-md border border-[#38BDF8]/40 bg-[#38BDF8]/10 px-2 py-1 font-mono text-xs text-[#38BDF8]">
      <Icon size={13} />
      {meta.label}
    </span>
  );
}

function ToolCard({ tool, target, kind, onCopy }) {
  const compatible = Boolean(kind && tool.accepts.includes(kind));
  const deepLink = target && kind && tool.link ? tool.link(target, kind) : null;
  const href = deepLink || tool.url;
  const mode = deepLink ? 'deep' : target ? 'copy' : 'open';

  const handleClick = () => {
    if (mode === 'copy') onCopy(target);
  };

  return (
    <article
      className={`group flex flex-col rounded-xl border bg-[#12151E] p-4 transition-colors ${
        compatible ? 'border-[#10B981]/50' : 'border-[#1E2433] hover:border-[#2B3346]'
      }`}
    >
      <div className="mb-2 flex items-start justify-between gap-2">
        <h3 className="font-semibold text-slate-100">{tool.name}</h3>
        <Badge type={tool.badge} />
      </div>
      <p className="mb-4 flex-1 text-sm leading-relaxed text-slate-400">{tool.description}</p>
      <div className="flex items-center justify-between gap-2">
        <span className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
          {mode === 'deep' && <span className="text-[#10B981]">● deschide direct rezultatul</span>}
          {mode === 'copy' && <span className="text-[#F59E0B]">● copiază și deschide site-ul</span>}
          {mode === 'open' && <span>● deschide site-ul</span>}
        </span>
        <a
          href={href}
          target="_blank"
          rel="noopener noreferrer"
          referrerPolicy="no-referrer"
          onClick={handleClick}
          className="inline-flex items-center gap-1.5 rounded-md bg-[#10B981]/15 px-3 py-1.5 text-sm font-medium text-[#10B981] ring-1 ring-[#10B981]/40 transition hover:bg-[#10B981]/25"
        >
          Lansează <ExternalLink size={14} />
        </a>
      </div>
    </article>
  );
}

/* ───────────────────────── Google dorks panel ───────────────────────── */

function DorkGenerator({ seed, onCopy }) {
  const [input, setInput] = useState(seed);
  useEffect(() => setInput(seed), [seed]);
  const dorks = useMemo(() => buildDorks(input), [input]);

  return (
    <section className="rounded-xl border border-[#1E2433] bg-[#12151E] p-5">
      <div className="mb-4 flex flex-col gap-3 sm:flex-row sm:items-center">
        <div className="relative flex-1">
          <Code2 className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" size={16} />
          <input
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="Domeniu (exemplu.ro) sau nume de persoană / firmă"
            spellCheck={false}
            autoComplete="off"
            className="w-full rounded-lg border border-[#1E2433] bg-[#090A0F] py-2.5 pl-9 pr-3 font-mono text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-[#38BDF8]/60"
          />
        </div>
        <span className="font-mono text-xs text-slate-500">
          {dorks.length ? `${dorks.length} interogări generate local` : 'introdu o țintă'}
        </span>
      </div>
      <ul className="grid gap-2 lg:grid-cols-2">
        {dorks.map((dork) => (
          <li key={dork.title} className="rounded-lg border border-[#1E2433] bg-[#090A0F] p-3">
            <div className="mb-1.5 flex items-center justify-between gap-2">
              <span className="text-sm font-medium text-slate-200">{dork.title}</span>
              <div className="flex items-center gap-1">
                <button
                  type="button"
                  onClick={() => onCopy(dork.query)}
                  title="Copiază interogarea"
                  className="rounded p-1.5 text-slate-500 transition hover:bg-[#1E2433] hover:text-slate-200"
                >
                  <ClipboardCopy size={14} />
                </button>
                <a
                  href={googleUrl(dork.query)}
                  target="_blank"
                  rel="noopener noreferrer"
                  referrerPolicy="no-referrer"
                  title="Deschide în Google"
                  className="rounded p-1.5 text-[#38BDF8] transition hover:bg-[#38BDF8]/10"
                >
                  <Search size={14} />
                </a>
              </div>
            </div>
            <code className="block break-all font-mono text-xs leading-relaxed text-[#38BDF8]/90">{dork.query}</code>
          </li>
        ))}
      </ul>
    </section>
  );
}

/* ───────────────────────── custom local instances ───────────────────────── */

function isAllowedUrl(value) {
  try {
    const parsed = new URL(value);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

function CustomLinksManager({ links, onAdd, onRemove, target, kind, onCopy }) {
  const [name, setName] = useState('');
  const [url, setUrl] = useState('');
  const [template, setTemplate] = useState('');
  const [error, setError] = useState('');

  const submit = (e) => {
    e.preventDefault();
    if (!name.trim()) return setError('Dă un nume instanței.');
    if (!isAllowedUrl(url.trim())) return setError('URL invalid: doar http:// sau https://.');
    if (template.trim() && (!template.includes('{TARGET}') || !isAllowedUrl(template.replace('{TARGET}', 'x')))) {
      return setError('Șablonul trebuie să fie un URL http(s) care conține {TARGET}.');
    }
    onAdd({ name: name.trim(), url: url.trim(), template: template.trim() });
    setName('');
    setUrl('');
    setTemplate('');
    setError('');
    return undefined;
  };

  const customTools = links.map((link) => ({
    id: link.id,
    module: 'custom',
    name: link.name,
    url: link.url,
    badge: 'CUSTOM',
    description: link.template ? `Șablon: ${link.template}` : 'Instanță locală, deschisă fără parametri.',
    accepts: link.template ? Object.keys(KIND_META) : [],
    link: link.template ? (t) => link.template.split('{TARGET}').join(enc(t)) : undefined,
  }));

  return (
    <section className="space-y-4">
      <form onSubmit={submit} className="grid gap-3 rounded-xl border border-[#1E2433] bg-[#12151E] p-5 md:grid-cols-[1fr_1.3fr_1.6fr_auto]">
        <input
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="Nume (ex. SpiderFoot)"
          className="rounded-lg border border-[#1E2433] bg-[#090A0F] px-3 py-2 text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-[#38BDF8]/60"
        />
        <input
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          placeholder="http://127.0.0.1:5001"
          spellCheck={false}
          className="rounded-lg border border-[#1E2433] bg-[#090A0F] px-3 py-2 font-mono text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-[#38BDF8]/60"
        />
        <input
          value={template}
          onChange={(e) => setTemplate(e.target.value)}
          placeholder="Opțional: http://127.0.0.1:5001/search?q={TARGET}"
          spellCheck={false}
          className="rounded-lg border border-[#1E2433] bg-[#090A0F] px-3 py-2 font-mono text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-[#38BDF8]/60"
        />
        <button
          type="submit"
          className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-[#38BDF8]/15 px-4 py-2 text-sm font-medium text-[#38BDF8] ring-1 ring-[#38BDF8]/40 transition hover:bg-[#38BDF8]/25"
        >
          <Plus size={15} /> Adaugă
        </button>
        {error && <p className="text-sm text-[#EF4444] md:col-span-4">{error}</p>}
        <p className="text-xs text-slate-500 md:col-span-4">
          Instanțele adăugate trăiesc doar în memoria acestui tab și dispar la CLEAR SESSION sau la închidere.
        </p>
      </form>
      {customTools.length > 0 ? (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {customTools.map((tool) => (
            <div key={tool.id} className="relative">
              <ToolCard tool={tool} target={target} kind={kind} onCopy={onCopy} />
              <button
                type="button"
                onClick={() => onRemove(tool.id)}
                title="Elimină"
                className="absolute right-2 top-10 rounded p-1 text-slate-600 transition hover:bg-[#EF4444]/10 hover:text-[#EF4444]"
              >
                <X size={14} />
              </button>
            </div>
          ))}
        </div>
      ) : (
        <p className="rounded-xl border border-dashed border-[#1E2433] p-6 text-center text-sm text-slate-500">
          Nicio instanță locală încă. Exemple: SpiderFoot (http://127.0.0.1:5001), OpenCTI self-hosted, Maltego Transform Hub.
        </p>
      )}
    </section>
  );
}

/* ───────────────────────── main application ───────────────────────── */

export default function ReconGrid() {
  const [rawTarget, setRawTarget] = useState('');
  const [activeModule, setActiveModule] = useState('all');
  const [opsecFilter, setOpsecFilter] = useState('all');
  const [onlyCompatible, setOnlyCompatible] = useState(false);
  const [customLinks, setCustomLinks] = useState([]);
  const [bannerOpen, setBannerOpen] = useState(true);
  const [flash, setFlash] = useState('');
  const nextIdRef = useRef(1);
  const { copy, wipeNow, secondsLeft, lastError } = useSecureClipboard();

  const kind = useMemo(() => detectKind(rawTarget), [rawTarget]);
  const target = useMemo(() => (kind ? normalizeFor(kind, rawTarget) : ''), [kind, rawTarget]);

  const showFlash = useCallback((message) => {
    setFlash(message);
    window.setTimeout(() => setFlash(''), 2500);
  }, []);

  const handleCopy = useCallback(async (text) => {
    const ok = await copy(text);
    if (ok) showFlash(`Copiat în clipboard · se șterge automat în ${CLIPBOARD_TTL_SECONDS}s`);
  }, [copy, showFlash]);

  const clearSession = useCallback(async () => {
    setRawTarget('');
    setActiveModule('all');
    setOpsecFilter('all');
    setOnlyCompatible(false);
    setCustomLinks([]);
    await wipeNow();
    showFlash('Sesiune golită: câmpuri, instanțe locale și clipboard.');
  }, [wipeNow, showFlash]);

  const visibleTools = useMemo(() => {
    return TOOLS.filter((tool) => {
      if (activeModule !== 'all' && tool.module !== activeModule) return false;
      if (opsecFilter !== 'all' && tool.badge !== opsecFilter) return false;
      if (onlyCompatible && kind && !tool.accepts.includes(kind)) return false;
      return true;
    }).sort((a, b) => {
      if (!kind) return 0;
      return Number(b.accepts.includes(kind)) - Number(a.accepts.includes(kind));
    });
  }, [activeModule, opsecFilter, onlyCompatible, kind]);

  const counts = useMemo(() => {
    const result = { all: TOOLS.length };
    for (const mod of MODULES) result[mod.id] = TOOLS.filter((t) => t.module === mod.id).length;
    return result;
  }, []);

  const compatibleCount = kind ? TOOLS.filter((t) => t.accepts.includes(kind)).length : 0;
  const deepCount = kind && target ? TOOLS.filter((t) => t.link && t.link(target, kind)).length : 0;

  const groupedTools = useMemo(() => {
    if (activeModule !== 'all' || kind) return null;
    return MODULES.filter((m) => m.id !== 'dorks')
      .map((m) => ({ module: m, tools: visibleTools.filter((t) => t.module === m.id) }))
      .filter((g) => g.tools.length > 0);
  }, [activeModule, kind, visibleTools]);

  const addCustomLink = (link) => {
    const id = `custom-${nextIdRef.current}`;
    nextIdRef.current += 1;
    setCustomLinks((list) => [...list, { ...link, id }]);
  };

  const sidebarItems = [
    { id: 'all', title: 'Toate modulele', icon: Layers, count: counts.all },
    ...MODULES.map((m) => ({ id: m.id, title: m.title, icon: m.icon, count: m.id === 'dorks' ? null : counts[m.id] })),
    { id: 'custom', title: 'Instanțe locale', icon: Link2, count: customLinks.length },
  ];

  const currentModule = MODULES.find((m) => m.id === activeModule);

  return (
    <div className="min-h-screen bg-[#090A0F] text-slate-200 antialiased">
      <div className="flex min-h-screen">
        {/* sidebar */}
        <aside className="hidden w-72 shrink-0 flex-col border-r border-[#1E2433] bg-[#0C0E15] lg:flex">
          <div className="flex items-center gap-3 border-b border-[#1E2433] px-5 py-5">
            <div className="grid h-10 w-10 place-items-center rounded-lg bg-[#10B981]/15 ring-1 ring-[#10B981]/40">
              <Radar className="text-[#10B981]" size={22} />
            </div>
            <div>
              <div className="font-mono text-sm font-bold tracking-[0.2em] text-slate-100">RECONGRID</div>
              <div className="font-mono text-[10px] tracking-wider text-slate-500">OSINT COMMAND CENTER</div>
            </div>
          </div>
          <nav className="flex-1 space-y-1 overflow-y-auto p-3">
            {sidebarItems.map((item) => {
              const Icon = item.icon;
              const active = activeModule === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveModule(item.id)}
                  className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-left text-sm transition ${
                    active ? 'bg-[#10B981]/10 text-[#10B981] ring-1 ring-[#10B981]/30' : 'text-slate-400 hover:bg-[#12151E] hover:text-slate-200'
                  }`}
                >
                  <Icon size={16} className="shrink-0" />
                  <span className="flex-1 leading-tight">{item.title}</span>
                  {item.count !== null && <span className="font-mono text-[11px] text-slate-500">{item.count}</span>}
                </button>
              );
            })}
          </nav>
          <div className="border-t border-[#1E2433] p-4 font-mono text-[10px] leading-relaxed text-slate-500">
            <div className="mb-1 flex items-center gap-1.5 text-[#10B981]">
              <ShieldCheck size={12} /> ZERO-HISTORY MODE
            </div>
            Nimic nu se salvează în localStorage sau sessionStorage. Totul trăiește doar în memoria tab-ului.
          </div>
        </aside>

        {/* main */}
        <main className="min-w-0 flex-1">
          <header className="sticky top-0 z-20 border-b border-[#1E2433] bg-[#090A0F]/95 px-4 py-4 backdrop-blur md:px-8">
            <div className="mb-3 flex items-center justify-between gap-3 lg:hidden">
              <div className="flex items-center gap-2">
                <Radar className="text-[#10B981]" size={20} />
                <span className="font-mono text-sm font-bold tracking-[0.2em]">RECONGRID</span>
              </div>
              <select
                value={activeModule}
                onChange={(e) => setActiveModule(e.target.value)}
                className="max-w-[55%] rounded-md border border-[#1E2433] bg-[#12151E] px-2 py-1.5 text-xs text-slate-200"
              >
                {sidebarItems.map((item) => (
                  <option key={item.id} value={item.id}>{item.title}</option>
                ))}
              </select>
            </div>

            {/* Universal Target Pivot Bar */}
            <div className="flex flex-col gap-3 xl:flex-row xl:items-center">
              <div className="relative flex-1">
                <Crosshair className="pointer-events-none absolute left-3.5 top-1/2 -translate-y-1/2 text-[#38BDF8]" size={18} />
                <input
                  value={rawTarget}
                  onChange={(e) => setRawTarget(e.target.value)}
                  placeholder="Scrie aici ce vrei să verifici: email, nume de utilizator, site, IP, telefon, portofel crypto, coordonate…"
                  spellCheck={false}
                  autoComplete="off"
                  autoCorrect="off"
                  autoCapitalize="off"
                  className="w-full rounded-xl border border-[#1E2433] bg-[#12151E] py-3.5 pl-11 pr-36 font-mono text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-[#38BDF8]/60 focus:ring-2 focus:ring-[#38BDF8]/15"
                />
                <div className="absolute right-3 top-1/2 -translate-y-1/2">
                  <KindChip kind={kind} />
                </div>
              </div>
              <button
                type="button"
                onClick={clearSession}
                className="inline-flex items-center justify-center gap-2 rounded-xl bg-[#EF4444]/15 px-5 py-3.5 font-mono text-sm font-bold tracking-wider text-[#EF4444] ring-1 ring-[#EF4444]/50 transition hover:bg-[#EF4444]/25"
              >
                <Trash2 size={16} /> CLEAR SESSION
              </button>
            </div>

            <div className="mt-3 flex flex-wrap items-center gap-2">
              {OPSEC_FILTERS.map((f) => (
                <button
                  key={f.id}
                  type="button"
                  onClick={() => setOpsecFilter(f.id)}
                  className={`rounded-full px-3 py-1 text-xs font-medium transition ${
                    opsecFilter === f.id
                      ? 'bg-[#38BDF8]/15 text-[#38BDF8] ring-1 ring-[#38BDF8]/50'
                      : 'text-slate-400 ring-1 ring-[#1E2433] hover:text-slate-200'
                  }`}
                >
                  {f.label}
                </button>
              ))}
              {kind && (
                <label className="ml-1 inline-flex cursor-pointer items-center gap-2 text-xs text-slate-400">
                  <input
                    type="checkbox"
                    checked={onlyCompatible}
                    onChange={(e) => setOnlyCompatible(e.target.checked)}
                    className="accent-[#10B981]"
                  />
                  Doar compatibile
                </label>
              )}
              <div className="ml-auto flex items-center gap-3 font-mono text-[11px] text-slate-500">
                {kind && (
                  <span>
                    <span className="text-[#10B981]">{compatibleCount}</span> compatibile · <span className="text-[#38BDF8]">{deepCount}</span> deep-link
                  </span>
                )}
                {secondsLeft > 0 && (
                  <span className="inline-flex items-center gap-1 text-[#F59E0B]">
                    <ClipboardCopy size={12} /> clipboard: {secondsLeft}s
                  </span>
                )}
              </div>
            </div>
          </header>

          <div className="space-y-6 px-4 py-6 md:px-8">
            {bannerOpen && (
              <div className="flex gap-3 rounded-xl border border-[#F59E0B]/40 bg-[#F59E0B]/[0.07] p-4">
                <AlertTriangle className="mt-0.5 shrink-0 text-[#F59E0B]" size={18} />
                <div className="flex-1 text-sm leading-relaxed text-slate-300">
                  <span className="font-semibold text-[#F59E0B]">Pe scurt, cum folosești aplicația · </span>
                  Scrie sus ce vrei să verifici (un email, un nume de utilizator, un site, un telefon) și apasă „Lansează” pe un card.
                  Cel mai util e să-ți verifici <span className="text-slate-100">propriile date</span>, ca să vezi ce se găsește public despre tine.
                  <span className="mt-2 block">
                    <span className="font-mono text-[#10B981]">PASSIVE</span> = sigur, doar citește informații publice ·{' '}
                    <span className="font-mono text-[#F59E0B]">LEAK-INTEL</span> = caută în date furate; folosește-l cu VPN ·{' '}
                    <span className="font-mono text-[#A855F7]">ENTERPRISE</span> = profesional, de obicei cu plată ·{' '}
                    <span className="font-mono text-[#EF4444]">ACTIVE-TRAP</span> = capcane care te anunță când cineva deschide ceva
                  </span>
                  <span className="mt-2 block text-slate-400">
                    Nu descărca fișiere de pe site-urile cu date furate și caută doar persoane sau firme despre care ai voie (tu însuți, firma ta sau cu acordul lor).
                  </span>
                </div>
                <button type="button" onClick={() => setBannerOpen(false)} className="self-start rounded p-1 text-slate-500 hover:text-slate-200" title="Ascunde">
                  <X size={16} />
                </button>
              </div>
            )}

            {(flash || lastError) && (
              <div className={`flex items-center gap-2 rounded-lg px-4 py-2.5 text-sm ${lastError ? 'bg-[#EF4444]/10 text-[#EF4444]' : 'bg-[#10B981]/10 text-[#10B981]'}`}>
                {lastError ? <AlertTriangle size={15} /> : <Check size={15} />}
                {lastError || flash}
              </div>
            )}

            {activeModule !== 'all' && activeModule !== 'custom' && currentModule && (
              <div className="flex items-center gap-3">
                <currentModule.icon className="text-[#10B981]" size={22} />
                <div>
                  <h1 className="text-lg font-semibold text-slate-100">{currentModule.title}</h1>
                  <p className="text-sm text-slate-500">{currentModule.subtitle}</p>
                </div>
              </div>
            )}

            {activeModule === 'dorks' && <DorkGenerator seed={kind === 'domain' || kind === 'name' ? target : ''} onCopy={handleCopy} />}

            {activeModule === 'custom' && (
              <>
                <div className="flex items-center gap-3">
                  <Link2 className="text-[#38BDF8]" size={22} />
                  <div>
                    <h1 className="text-lg font-semibold text-slate-100">Instanțe locale</h1>
                    <p className="text-sm text-slate-500">SpiderFoot, Maltego, OpenCTI și alte unelte rulate pe mașina ta</p>
                  </div>
                </div>
                <CustomLinksManager
                  links={customLinks}
                  onAdd={addCustomLink}
                  onRemove={(id) => setCustomLinks((list) => list.filter((l) => l.id !== id))}
                  target={target}
                  kind={kind}
                  onCopy={handleCopy}
                />
              </>
            )}

            {activeModule !== 'dorks' && activeModule !== 'custom' && (
              groupedTools ? (
                <div className="space-y-8">
                  {groupedTools.map(({ module, tools }) => (
                    <section key={module.id}>
                      <button
                        type="button"
                        onClick={() => setActiveModule(module.id)}
                        className="mb-3 flex items-center gap-2 text-left"
                      >
                        <module.icon className="text-[#10B981]" size={17} />
                        <h2 className="font-semibold text-slate-100">{module.title}</h2>
                        <span className="text-sm text-slate-500">· {module.subtitle}</span>
                      </button>
                      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
                        {tools.map((tool) => (
                          <ToolCard key={tool.id} tool={tool} target={target} kind={kind} onCopy={handleCopy} />
                        ))}
                      </div>
                    </section>
                  ))}
                  <section>
                    <button type="button" onClick={() => setActiveModule('dorks')} className="mb-3 flex items-center gap-2 text-left">
                      <Code2 className="text-[#10B981]" size={17} />
                      <h2 className="font-semibold text-slate-100">Google Dorks Generator</h2>
                      <span className="text-sm text-slate-500">· deschide generatorul</span>
                    </button>
                  </section>
                </div>
              ) : visibleTools.length > 0 ? (
                <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
                  {visibleTools.map((tool) => (
                    <ToolCard key={tool.id} tool={tool} target={target} kind={kind} onCopy={handleCopy} />
                  ))}
                </div>
              ) : (
                <div className="rounded-xl border border-dashed border-[#1E2433] p-10 text-center">
                  <Archive className="mx-auto mb-3 text-slate-600" size={28} />
                  <p className="text-sm text-slate-500">Niciun instrument nu corespunde filtrelor curente.</p>
                </div>
              )
            )}

            {kind && activeModule === 'all' && (kind === 'domain' || kind === 'name') && (
              <DorkGenerator seed={target} onCopy={handleCopy} />
            )}
          </div>
        </main>
      </div>
    </div>
  );
}
