/* The routes, from the frontend build brief (section 7.1). In the dev server the
   page starts at "/", which is the same as "/app/". Signed out, "/app/" is the
   product page; signed in, it is Triage. The product page is also at /app/about. */

export type Route =
  | { name: 'triage' }
  | { name: 'queue' }
  | { name: 'analysis'; id: number }
  | { name: 'batch'; id: number }
  | { name: 'campaigns' }
  | { name: 'campaign'; id: number }
  | { name: 'audit' }
  | { name: 'health' }
  | { name: 'settings' }
  | { name: 'users' }
  | { name: 'tokens' }
  | { name: 'mailboxes' }
  | { name: 'login' }
  | { name: 'privacy' }
  | { name: 'help' }
  | { name: 'about' }
  | { name: 'setup' }
  | { name: 'signup' }
  | { name: 'join'; token: string }
  | { name: 'forgot' }
  | { name: 'reset'; token: string }
  | { name: 'verify-email'; token: string }
  | { name: 'profile' }
  | { name: 'welcome' }
  | { name: 'feedback' }
  | { name: 'not-found' };

const SIMPLE = ['audit', 'health', 'settings', 'users', 'tokens', 'mailboxes', 'login', 'privacy', 'help', 'about', 'setup', 'signup', 'profile', 'welcome', 'feedback', 'forgot'] as const;

export function parseRoute(pathname: string): Route {
  const path = pathname.replace(/\/+$/, '') || '/';
  if (path === '/' || path === '/app') return { name: 'triage' };
  if (path === '/app/analyses') return { name: 'queue' };
  const analysis = path.match(/^\/app\/analyses\/(\d{1,12})$/);
  if (analysis) return { name: 'analysis', id: Number(analysis[1]) };
  const batch = path.match(/^\/app\/batches\/(\d{1,12})$/);
  if (batch) return { name: 'batch', id: Number(batch[1]) };
  if (path === '/app/campaigns') return { name: 'campaigns' };
  const campaign = path.match(/^\/app\/campaigns\/(\d{1,12})$/);
  if (campaign) return { name: 'campaign', id: Number(campaign[1]) };
  // an invitation's token: URL-safe base64, as the server makes it
  const join = path.match(/^\/app\/join\/([A-Za-z0-9_-]{20,128})$/);
  if (join) return { name: 'join', token: join[1] };
  // the links in mail: a new password, and an address confirmed
  const link = path.match(/^\/app\/(reset|verify-email)\/([A-Za-z0-9_-]{20,128})$/);
  if (link) return { name: link[1] as 'reset' | 'verify-email', token: link[2] };
  for (const name of SIMPLE) {
    if (path === `/app/${name}`) return { name };
  }
  return { name: 'not-found' };
}

export const ADMIN_ONLY: Route['name'][] = ['health', 'settings', 'users', 'tokens', 'mailboxes'];

/** Pages anyone can read, signed in or not. */
export const PUBLIC_ROUTES: Route['name'][] = ['about', 'privacy', 'help'];

/** Pages for getting in: setting the server up, creating an account, joining with an invitation, and a forgotten
    password. Signed in, a link that confirms an email address opens in the console. */
export const ACCOUNT_ROUTES: Route['name'][] = ['setup', 'signup', 'join', 'forgot', 'reset', 'verify-email'];

/** What a signed-out visitor sees: the product page at the start, a public page, a page for getting in, or the
    sign-in form. */
export function signedOutView(route: Route): 'landing' | 'public' | 'account' | 'login' {
  if (route.name === 'triage' || route.name === 'about') return 'landing';
  if (ACCOUNT_ROUTES.includes(route.name)) return 'account';
  return PUBLIC_ROUTES.includes(route.name) ? 'public' : 'login';
}

const TITLES: Record<Route['name'], string> = {
  triage: 'Triage',
  queue: 'Queue',
  analysis: 'Analysis',
  batch: 'Batch',
  campaigns: 'Campaigns',
  campaign: 'Campaign',
  audit: 'Audit log',
  health: 'Health',
  settings: 'Settings',
  users: 'Users',
  tokens: 'API tokens',
  mailboxes: 'Mailboxes',
  login: 'Sign in',
  privacy: 'Privacy and terms',
  help: 'How to check an email for phishing (.eml)',
  about: 'Phishing email triage',
  setup: 'Set up PhishHawk',
  signup: 'Create an account',
  join: 'Join an organization',
  forgot: 'Forgot your password',
  reset: 'Choose a new password',
  'verify-email': 'Confirm your email',
  profile: 'Your profile',
  welcome: 'Welcome',
  feedback: 'Feedback',
  'not-found': 'Page not found',
};

/** The browser tab's title. Signed out, the start page is the product page and
    every page but the public ones is the sign-in page. */
export function pageTitle(route: Route, signedIn: boolean): string {
  const view = signedOutView(route);
  const name = signedIn ? TITLES[route.name] : view === 'landing' ? TITLES.about : view === 'login' ? TITLES.login : TITLES[route.name];
  const numbered = signedIn && 'id' in route;
  return `${numbered ? `${name} ${route.id}` : name} · PhishHawk`;
}
