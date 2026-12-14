const MODULES = [
  {
    id: 'A',
    name: 'Core Java',
    page: '/Topic-A-Core-Java.html',
    video: '/videos/01-Core-Java.mp4',
    desc: 'OOP, Collections, Concurrency, JVM, Exceptions, Generics',
  },
  {
    id: 'B',
    name: 'Java 8 & Streams',
    page: '/Topic-B-Java8-Streams.html',
    video: '/videos/02-Java8-Streams-Coding.mp4',
    desc: 'Lambdas, Streams, Optional, Functional Interfaces, Coding Qs',
  },
  {
    id: 'C',
    name: 'Spring Boot & JPA',
    page: '/Topic-C-Spring-Boot.html',
    video: '/videos/03-Spring-Boot-JPA-Testing.mp4',
    desc: 'IoC, Auto-Config, REST, Spring Data JPA, Transactions, Testing',
  },
  {
    id: 'D',
    name: 'Security & Microservices',
    page: '/Topic-D-Security-Microservices.html',
    video: '/videos/04-Security-Microservices.mp4',
    desc: 'Spring Security, JWT/OAuth2, Kafka, Resilience4j, Distributed Systems',
  },
  {
    id: 'E',
    name: 'SQL, Angular & HR',
    page: '/Topic-E-SQL-Angular-HR.html',
    video: '/videos/05-SQL-Angular-Interview-Delivery.mp4',
    desc: 'SQL Queries, Indexing, Angular Signals/RxJS, Behavioral & HR',
  },
  {
    id: 'F',
    name: 'Production Scenarios',
    page: '/Topic-F-Production-Scenarios.html',
    video: '/videos/06-Production-Scenarios.mp4',
    desc: 'Memory Leaks, Deadlocks, Slow Queries, Outage Troubleshooting',
  },
  {
    id: 'G',
    name: 'Practice Programs',
    page: '/Topic-G-Practice-Programs.html',
    video: '/videos/07-Practice-Programs.mp4',
    desc: '49 Coding Problems with Solutions & Interactive Visualizations',
  },
  {
    id: 'FULL',
    name: 'Full Combined Guide',
    page: '/index.html',
    video: null,
    desc: 'All-in-one searchable site (index.html, Interview-Prep.html, APK)',
  },
  {
    id: 'PDF',
    name: 'Printable PDFs',
    page: '/Interview-Guide-Concise.pdf',
    video: null,
    desc: 'Concise & In-Depth Interview Guide PDFs',
  },
];

const ALL_MODULE_IDS = MODULES.map((m) => m.id);
const TOPIC_MODULE_IDS = ['A', 'B', 'C', 'D', 'E', 'F', 'G'];

const PATH_TO_MODULE = new Map([
  ['/', 'FULL'],
  ['/index.html', 'FULL'],
  ['/Interview-Prep.html', 'FULL'],
  ['/downloads/Java-Interview-Prep.apk', 'FULL'],
  ['/Interview-Guide-Concise.pdf', 'PDF'],
  ['/Interview-Guide-InDepth.pdf', 'PDF'],
]);

for (const m of MODULES) {
  if (m.page && !PATH_TO_MODULE.has(m.page)) PATH_TO_MODULE.set(m.page, m.id);
  if (m.video) PATH_TO_MODULE.set(m.video, m.id);
}

function normalizeAllowedModules(input, fallback = ALL_MODULE_IDS) {
  if (!Array.isArray(input)) return [...fallback];
  const valid = new Set(ALL_MODULE_IDS);
  const unique = [];
  for (const item of input) {
    const id = String(item || '').trim().toUpperCase();
    if (valid.has(id) && !unique.includes(id)) unique.push(id);
  }
  return unique;
}

function normalizeSessionLimit(value, fallback = 1) {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(1, Math.min(20, Math.floor(n)));
}

function getEffectiveModules(user) {
  if (!user) return [];
  if (user.role === 'admin') return [...ALL_MODULE_IDS];
  return normalizeAllowedModules(user.allowedModules, ALL_MODULE_IDS);
}

function getRequiredModuleForPath(pathname) {
  return PATH_TO_MODULE.get(pathname) || null;
}

const DOWNLOAD_PATHS = new Set([
  '/Interview-Guide-Concise.pdf',
  '/Interview-Guide-InDepth.pdf',
  '/downloads/Java-Interview-Prep.apk',
]);

function isDownloadPath(pathname) {
  return DOWNLOAD_PATHS.has(pathname);
}

function canUserAccessPath(user, pathname) {
  if (!user || user.status !== 'approved') return false;
  if (pathname === '/admin.html') return user.role === 'admin';
  if (pathname === '/modules.html') return true;
  if (user.role === 'admin') return true;

  if (isDownloadPath(pathname) && !user.allowDownloads) {
    return false;
  }

  const required = getRequiredModuleForPath(pathname);
  if (!required) return true;
  return getEffectiveModules(user).includes(required);
}

module.exports = {
  MODULES,
  ALL_MODULE_IDS,
  TOPIC_MODULE_IDS,
  normalizeAllowedModules,
  normalizeSessionLimit,
  getEffectiveModules,
  getRequiredModuleForPath,
  isDownloadPath,
  canUserAccessPath,
};
