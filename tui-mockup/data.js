// Realistic TUI fixtures, catalogs, and scenario presets mirroring internal/tui & internal/connection.

window.TUI_DATA = (function () {
  'use strict';

  const CONN_STATES = {
    NotSetUp:        { id: 'NotSetUp',        label: 'Not set up',         tone: 'muted'  },
    SavedNotChecked: { id: 'SavedNotChecked', label: 'Saved, not checked', tone: 'warn'   },
    Checking:        { id: 'Checking',        label: 'Checking',           tone: 'muted'  },
    KeyWorks:        { id: 'KeyWorks',        label: 'Key works',          tone: 'ok'     },
    Rejected:        { id: 'Rejected',        label: 'Rejected',           tone: 'danger' },
    Unreachable:     { id: 'Unreachable',     label: 'Not reachable',      tone: 'warn'   },
    Working:         { id: 'Working',         label: 'Working',            tone: 'ok'     },
    Broken:          { id: 'Broken',          label: "Can't connect",      tone: 'danger' },
  };

  const PROVIDERS = [
    {
      id: 'openai',
      label: 'OpenAI API',
      description: 'API key, or any OpenAI-compatible gateway',
      envVar: 'OPENAI_API_KEY',
      defaultBaseURL: '',
      hintModel: 'gpt-4o',
      keyless: false,
      editableBaseURL: true,
      models: ['gpt-5', 'gpt-4.1', 'gpt-4.1-mini', 'gpt-4o', 'gpt-4o-mini', 'o3', 'o4-mini'],
    },
    {
      id: 'anthropic',
      label: 'Anthropic API',
      description: 'API key from the Anthropic console',
      envVar: 'ANTHROPIC_API_KEY',
      defaultBaseURL: '',
      hintModel: 'claude-sonnet-4-20250514',
      keyless: false,
      editableBaseURL: false,
      models: [
        'claude-sonnet-4-20250514',
        'claude-sonnet-4-5',
        'claude-opus-4-5',
        'claude-opus-4-1',
        'claude-haiku-4-5',
        'claude-3-7-sonnet-20250219',
        'claude-3-5-sonnet-20241022',
        'claude-3-5-haiku-20241022',
        'claude-3-opus-20240229',
      ],
    },
    {
      id: 'openrouter',
      label: 'OpenRouter',
      description: 'One API key for many providers',
      envVar: 'OPENROUTER_API_KEY',
      defaultBaseURL: '',
      hintModel: 'anthropic/claude-sonnet-4.6',
      keyless: false,
      editableBaseURL: false,
      models: [
        'anthropic/claude-sonnet-4.6',
        'anthropic/claude-haiku-4.5',
        'openai/gpt-5',
        'google/gemini-2.5-pro',
        'deepseek/deepseek-r1',
      ],
    },
    {
      id: 'lmstudio',
      label: 'LM Studio',
      description: 'Local server on this machine. No key.',
      envVar: '',
      defaultBaseURL: 'http://localhost:1234/v1',
      hintModel: 'local-model',
      keyless: true,
      editableBaseURL: true,
      models: ['qwen2.5-coder-32b-instruct', 'llama-3.3-70b-instruct', 'mistral-small-24b'],
    },
  ];

  const LEGACY_CODEX = {
    id: 'codex',
    label: 'ChatGPT via Codex CLI login',
    description: 'Replaced by Sign in with ChatGPT soon',
    envVar: '',
    defaultBaseURL: '',
    hintModel: '',
    keyless: false,
    editableBaseURL: false,
    legacy: true,
    models: [],
  };

  function providerByID(id) {
    if (id === LEGACY_CODEX.id) return LEGACY_CODEX;
    return PROVIDERS.find((x) => x.id === id) || null;
  }

  const SECURITY_PROFILES = [
    {
      id: 'extra_strict',
      label: 'extra_strict',
      title: 'Extra strict',
      description: 'Denies most changes and unknown commands; asks before file creation or network access.',
      recommended: false,
      hash: '9a11e402bc713e88d2f4',
    },
    {
      id: 'reasonable',
      label: 'reasonable',
      title: 'Reasonable',
      description: 'Allows routine reads; asks before changing files or the system.',
      recommended: true,
      hash: 'c8a54ba392b2fc0169c8',
    },
    {
      id: 'llm_advisor',
      label: 'llm_advisor',
      title: 'LLM advisor',
      description: 'Same rules as reasonable, plus the Fast model adds untrusted advice on approval cards.',
      recommended: false,
      hash: '7f29d108ab44ef1290c1',
    },
    {
      id: 'less_strict',
      label: 'less_strict',
      title: 'Less strict',
      description: 'Like reasonable, but credential access can be approved instead of denied, with larger limits; every change still asks.',
      recommended: false,
      hash: '4d83c651ff20a188b5e3',
    },
    {
      id: 'minimal',
      label: 'minimal',
      title: 'Minimal',
      description: 'For disposable machines and labs: runs the changes it allows without asking (tainted sessions, scheduled changes, irreversible PROD changes and critical system paths still ask); raw devices and credentials can be approved; largest limits.',
      recommended: false,
      hash: '2e07a914cd551b32e7a0',
    },
  ];

  const HELP_SECTIONS = [
    {
      title: 'Navigation',
      entries: [
        ['1-4', 'Jump to Chat, Approvals, Jobs, or Config (when not typing)'],
        ['Tab / Shift+Tab', 'Move to next or previous tab'],
        ['↑ / ↓  (or j / k)', 'Move selection or scroll one line'],
        ['Ctrl+U / Ctrl+D', 'Scroll half a page up or down'],
        ['g / G', 'Jump to top or bottom (when not typing)'],
        ['?', 'Toggle this keyboard reference (or /help in Chat)'],
        ['q / Ctrl+C', 'Quit when idle; cancel turn when running'],
      ],
    },
    {
      title: 'Chat',
      entries: [
        ['Enter', 'Send prompt (or run selected slash command)'],
        ['Shift+Enter / Ctrl+J', 'Insert a newline in the prompt'],
        ['/', 'Open inline command palette above the composer'],
        ['[ / ]  (or Ctrl+P/N)', 'Select previous or next tool call'],
        ['e  (or Ctrl+E)', 'Expand or collapse selected tool call'],
        ['Esc', 'Cancel running turn, close palette, or focus transcript'],
        ['i', 'Return from transcript browse to composer'],
        ['Ctrl+G', 'Jump to bottom and resume auto-follow'],
      ],
    },
    {
      title: 'Approvals & Effect Cards',
      entries: [
        ['Enter / Space', 'Open selected Effect Card'],
        ['↑ / ↓  ·  Ctrl+U/D', 'Scroll card details (Tier 2 requires reading to the end)'],
        ['Ctrl+E / Ctrl+T', 'Expand or collapse effects list / taint sources'],
        ['a / r  (Tier 1)', 'Approve once / reject action'],
        ['Type name + Enter', 'Confirm high-risk Tier 2 action (Ctrl+R rejects)'],
        ['Esc', 'Close card or cancel running turn'],
      ],
    },
    {
      title: 'Jobs & Config',
      entries: [
        ['← / →  (or h / l)', 'Switch Jobs sub-tab (Scheduled, Blocked, Recovery)'],
        ['p / x', 'Jobs: pause or resume job / queue immediate run'],
        ['i / R', 'Recovery: inspect manifest / start restore'],
        ['c', 'Open Config › Connection from Approvals, Jobs, or Config'],
        ['r / v / d', 'Config: refresh doctor / check secret helpers / toggle passing checks'],
        ['p', 'Config: change security profile inline'],
      ],
    },
  ];

  const HELP_ENTRIES = HELP_SECTIONS.flatMap((s) => s.entries);

  const SLASH_COMMANDS = [
    { cmd: '/connect',   desc: 'Open Config › Connection' },
    { cmd: '/help',      desc: 'Open keyboard shortcuts' },
    { cmd: '/clear',     desc: 'Clear visible transcript (history stays)' },
    { cmd: '/approvals', desc: 'Switch to Approvals tab' },
    { cmd: '/jobs',      desc: 'Switch to Jobs tab' },
    { cmd: '/config',    desc: 'Switch to Config tab' },
    { cmd: '/tier1',     desc: 'Simulate a Tier 1 approval card' },
    { cmd: '/tier2',     desc: 'Simulate a Tier 2 production approval card' },
    { cmd: '/error',     desc: 'Simulate a provider error line' },
    { cmd: '/exit',      desc: 'Quit the TUI' },
  ];

  function makeTier1Approval(offsetMin) {
    return {
      id: 'apr-tier1-nginx',
      source: 'session',
      blockedReason: '',
      createdAgoSec: 240,
      expiresAt: Date.now() + (offsetMin || 15) * 60 * 1000,
      request: {
        id: 'apr-tier1-nginx',
        reason: 'service.changes requires approval under reasonable profile',
        grantDigest: 'a1b2c3d4e5f67890abcdef1234567890abcd',
        advice: 'Restarting nginx reloads the updated TLS certificate with brief worker handoff.',
        card: {
          tier: 1,
          action: 'service_manage',
          summary: 'Restart nginx service',
          target: { host: 'web-01', environment: 'staging', verified: true, local: false },
          reversibility: 'reversible',
          reversibilityText: 'Reversible (can be undone directly)',
          command: 'systemctl restart nginx',
          salientTarget: 'nginx.service',
          targets: ['nginx.service'],
          taint: [],
          changes: [
            {
              kind: 'service',
              action: 'restart',
              subject: 'nginx.service',
              before: 'active (running, pid 1420)',
              after: 'active (restarted)',
              stateful: false,
            },
          ],
          effects: [
            { setting: 'service.changes', detail: 'restart unit', target: 'nginx.service' },
          ],
        },
      },
    };
  }

  function makeTier2Approval(offsetMin) {
    return {
      id: 'apr-tier2-postgres',
      source: 'session',
      blockedReason: '',
      createdAgoSec: 45,
      expiresAt: Date.now() + (offsetMin || 10) * 60 * 1000,
      request: {
        id: 'apr-tier2-postgres',
        reason: 'container.compose_manage touches stateful volume on PROD target',
        grantDigest: 'f9e8d7c6b5a432109876543210fedcba9876',
        advice: 'Recreating postgres-primary upgrades the container image from 16.2 to 16.4 while reusing volume pgdata. Verify a recent WAL backup exists first.',
        card: {
          tier: 2,
          action: 'compose_manage',
          summary: 'Recreate postgres container with updated image',
          target: { host: 'prod-db-01', environment: 'prod', verified: true, local: false },
          reversibility: 'irreversible',
          reversibilityText: 'Irreversible (cannot be undone)',
          tier2Reasons: 'PROD target, tainted session, stateful change, irreversible action',
          command: 'docker compose -f /srv/db/compose.yml up -d --force-recreate postgres',
          salientTarget: 'postgres-primary',
          targets: ['postgres-primary', '/srv/db/compose.yml'],
          taint: [
            { label: 'web_fetch:release-notes.example.org' },
          ],
          changes: [
            {
              kind: 'container',
              action: 'recreate',
              subject: 'postgres-primary',
              before: 'postgres:16.2 (volume pgdata)',
              after: 'postgres:16.4 (volume pgdata)',
              stateful: true,
            },
            {
              kind: 'file',
              action: 'modify',
              subject: '/srv/db/compose.yml',
              stateful: false,
              diff: [
                '@@ -4,7 +4,7 @@ services:',
                '   postgres:',
                '     container_name: postgres-primary',
                '-    image: postgres:16.2',
                '+    image: postgres:16.4',
                '     restart: unless-stopped',
                '     volumes:',
                '       - pgdata:/var/lib/postgresql/data',
              ].join('\n'),
            },
          ],
          effects: [
            { setting: 'container.compose_manage', detail: 'recreate stateful container', target: 'postgres-primary' },
            { setting: 'filesystem.modify', detail: 'write compose manifest', target: '/srv/db/compose.yml' },
            { setting: 'service.disruption', detail: 'brief database downtime during container swap', target: 'prod-db-01' },
          ],
        },
      },
    };
  }

  function makeJobApproval(id, tier, offsetMin) {
    const base = tier === 2 ? makeTier2Approval(offsetMin) : makeTier1Approval(offsetMin);
    base.id = id;
    base.request.id = id;
    base.source = 'scheduled';
    return base;
  }

  function clone(v) {
    return JSON.parse(JSON.stringify(v));
  }

  // kinds: no_salient | suspicious_env | local | via | many_taint | expired | blocked | long_reasons
  function makeEdgeApproval(kind) {
    let a;
    if (kind === 'local' || kind === 'expired') a = makeTier1Approval(15);
    else a = makeTier2Approval(10);
    const card = a.request.card;
    a.id = a.request.id = 'apr-edge-' + kind;
    if (kind === 'no_salient') {
      card.salientTarget = '';
      card.targets = ['postgres-primary', 'postgres-replica'];
      card.summary = 'Recreate both postgres containers';
    } else if (kind === 'suspicious_env') {
      card.target = { host: 'db-02', environment: 'pr\u043ed', verified: false, local: false };
      card.tier2Reasons = 'suspicious environment label, stateful change, irreversible action';
    } else if (kind === 'local') {
      card.target = { host: 'Glebs-MacBook-Pro', environment: '', verified: false, local: true };
      card.action = 'file_write';
      card.summary = 'Write ~/.ssh/config';
      card.command = '';
      card.salientTarget = '~/.ssh/config';
      card.targets = ['~/.ssh/config'];
      card.changes = [
        { kind: 'file', action: 'create', subject: '~/.ssh/config.d/bastion', after: '0600 · 214 B', stateful: false },
        { kind: 'file', action: 'delete', subject: '~/.ssh/known_hosts.old', before: '0644 · 3.1 KiB', stateful: false },
      ];
    } else if (kind === 'via') {
      card.changes = [
        { kind: 'container', action: 'recreate', via: 'docker compose', subject: 'postgres-primary', before: 'postgres:16.2 (volume pgdata)', stateful: true },
        { kind: 'service', action: 'reload', via: 'systemctl', subject: 'pgbouncer.service', after: 'active (reloaded)', stateful: false },
      ];
    } else if (kind === 'many_taint') {
      card.taint = [
        { label: 'web_fetch:status.example.com' },
        { label: 'log_inspect:/var/log/nginx/error.log' },
        { label: 'file_read:/tmp/ticket-412.txt' },
        { label: 'web_fetch:docs.example.org/changelog' },
        { label: 'log_inspect:/var/log/auth.log' },
        { label: 'web_fetch:release-notes.example.org' },
      ];
    } else if (kind === 'expired') {
      a.expiresAt = Date.now() - 5000;
    } else if (kind === 'blocked') {
      a.blockedReason = 'security policy changed since this card was reviewed';
    } else if (kind === 'long_reasons') {
      card.tier2Reasons = 'PROD target, tainted session, stateful change, irreversible action, critical system path, shell metacharacters in command, network egress to unverified host';
      card.reversibilityText = 'Irreversible (cannot be undone: the old data volume is detached and pruned by the compose recreate step)';
    }
    return a;
  }

  // Mirrors JobsView.pendingForBlocked: blocked scheduled work surfaces in the Approvals tab.
  function pendingForBlocked(b) {
    const p = b.approval;
    let reason = '';
    if (b.policyChanged) reason = (b.policyReason || '').trim() || 'security policy changed. Run the job again for a fresh review';
    return Object.assign({}, p, {
      source: b.jobName ? 'job:' + b.jobName : 'scheduled',
      blockedReason: reason,
    });
  }

  // Mirrors ApprovalsView.Pending: session approvals followed by the Jobs source.
  function pendingApprovals(state) {
    const out = state.approvals.items.slice();
    const snap = state.jobs && state.jobs.snap;
    if (snap && !snap.schedulerErr) {
      for (const b of snap.blocked) out.push(pendingForBlocked(b));
    }
    return out;
  }

  function makeRecoveryApproval() {
    return {
      id: 'recover-op-99887766',
      source: 'recovery',
      blockedReason: '',
      createdAgoSec: 0,
      expiresAt: Date.now() + 5 * 60 * 1000,
      request: {
        id: 'recover-op-99887766',
        reason: 'operator recovery action',
        grantDigest: '99887766554433221100aabbccddeeff1122',
        advice: '',
        card: {
          tier: 1,
          action: 'recovery_manage',
          summary: 'Restore /etc/nginx/sites-enabled/default · digest 998877665544',
          target: { host: 'web-01', environment: 'staging', verified: true, local: false },
          reversibility: 'recoverable',
          reversibilityText: 'Recoverable (snapshot recorded)',
          command: 'cvkeharness recovery restore op-998877665',
          salientTarget: '/etc/nginx/sites-enabled/default',
          targets: ['/etc/nginx/sites-enabled/default', '/etc/nginx/nginx.conf'],
          taint: [],
          changes: [
            {
              kind: 'file',
              action: 'restore',
              subject: '/etc/nginx/sites-enabled/default',
              before: 'sha256:88aa11cc (1492 B)',
              after: 'sha256:44bb22dd (1380 B)',
              stateful: false,
            },
          ],
          effects: [
            { setting: 'recovery.restore', detail: 'restore backup snapshot', target: 'op-998877665' },
          ],
        },
      },
    };
  }

  function defaultChatItems() {
    return [
      { kind: 'user', text: 'Why is nginx using so much disk, and is the config valid?' },
      {
        kind: 'tool',
        tool: {
          callID: 'tc-1',
          name: 'shell',
          summary: 'du -sh /var/log/nginx/*',
          confinement: 'confined',
          decision: 'allow',
          unapproved: '',
          status: 'ok',
          detail: '',
          bytes: 312,
          lines: 6,
          truncated: false,
          running: false,
          expanded: false,
          taint: '',
        },
      },
      {
        kind: 'tool',
        tool: {
          callID: 'tc-2',
          name: 'log_inspect',
          summary: 'tail -n 40 /var/log/nginx/error.log',
          confinement: 'confined',
          decision: 'allow',
          unapproved: '',
          status: 'ok',
          detail: '',
          bytes: 1842,
          lines: 42,
          truncated: true,
          running: false,
          expanded: true,
          taint: 'log_inspect:/var/log/nginx/error.log',
        },
      },
      {
        kind: 'tool',
        tool: {
          callID: 'tc-3',
          name: 'shell',
          summary: 'rm -rf /etc/nginx',
          confinement: 'unconfined',
          decision: 'deny',
          unapproved: '',
          status: 'denied',
          detail: 'filesystem.delete denied by reasonable policy',
          bytes: 0,
          lines: 0,
          truncated: false,
          running: false,
          expanded: false,
          taint: '',
        },
      },
      {
        kind: 'assistant',
        text: 'The access log under /var/log/nginx/access.log has grown to 4.2 GiB.\nLogrotate did not run because the daily timer is inactive, and worker reload is still waiting on approval.',
      },
      {
        kind: 'approval',
        approval: {
          reqID: 'apr-tier1-nginx',
          action: 'service_manage',
          outcome: '',
        },
      },
      { kind: 'notice', text: 'Context trimmed: 1 older message dropped.' },
    ];
  }

  function defaultJobsSnapshot() {
    return {
      loaded: true,
      backendMissing: false,
      schedulerErr: '',
      loadErr: '',
      daemonRunning: false,
      activeLeases: 0,
      queueDepth: 1,
      currentPolicyHash: 'c8a54ba392b2fc0169c8',
      recoveryConfigured: true,
      recoveryNote: '',
      jobs: [
        {
          id: 'job-001',
          name: 'check-nginx-health',
          enabled: true,
          state: 'waiting_approval',
          schedule: 'Every 15m',
          nextRunText: 'in 15m (12:15 UTC)',
          lastRunText: 'waiting for approval',
          prompt: 'Verify nginx workers, disk headroom, and TLS certificate expiry',
          pinnedPolicyHash: 'c8a54ba392b2fc0169c8',
          pinStatus: 'current',
          toolAllowlist: 'file_read,service_inspect,log_inspect',
          probe: '/usr/bin/systemctl is-active nginx · expect exit 0 · stdout ~ /^active$/ · timeout 5s',
          probeUnreadable: false,
          lastProbe: 'probe exit code differed from the expected code (exit 3) · 2m ago',
          breaker: { llmRuns: 1, runsPerHour: 3, tokens: 4200, tokensPerHour: 50000, openUntil: null },
          lastSummary: 'Operator approval required.',
        },
        {
          id: 'job-002',
          name: 'nightly-apt-audit',
          enabled: true,
          state: 'idle',
          schedule: 'Daily 03:00 UTC',
          nextRunText: 'in 8h 24m (03:00 UTC)',
          lastRunText: 'ok · 15h ago',
          prompt: 'Check pending security updates via apt-get -s upgrade and summarize CVEs',
          pinnedPolicyHash: '9a11e402bc713e88d2f4',
          pinStatus: 'needs_repin',
          toolAllowlist: 'package_manage,file_read',
          probe: '',
          lastProbe: '',
          breaker: { llmRuns: 0, runsPerHour: 2, tokens: 0, tokensPerHour: 30000, openUntil: null },
          lastSummary: '0 critical security upgrades pending.',
        },
        {
          id: 'job-003',
          name: 'disk-quota-watch',
          enabled: false,
          state: 'paused',
          schedule: 'Every 1h',
          nextRunText: 'paused',
          lastRunText: 'failed · 2d ago',
          prompt: 'Alert if any mounted volume exceeds 85% usage',
          pinnedPolicyHash: 'c8a54ba392b2fc0169c8',
          pinStatus: 'current',
          toolAllowlist: 'shell',
          probe: '',
          lastProbe: '',
          breaker: null,
          lastSummary: 'df timed out on stale NFS mount /mnt/archive.',
        },
      ],
      blocked: [
        {
          approval: makeJobApproval('apr-job-nginx-health', 1, 15),
          jobName: 'check-nginx-health',
          createdAt: Date.now() - 4 * 60 * 1000,
          policyChanged: false,
          policyReason: '',
        },
        {
          approval: makeJobApproval('apr-job-apt-audit', 2, 40),
          jobName: 'nightly-apt-audit',
          createdAt: Date.now() - (2 * 60 + 17) * 60 * 1000,
          policyChanged: true,
          policyReason: 'security policy changed since this card was reviewed',
        },
      ],
      recovery: [
        {
          id: 'op-998877665',
          status: 'committed',
          updatedAgo: '12m ago',
          updatedISO: '2026-12-07T00:23:10Z',
          digest: '99887766554433221100',
          problem: '',
          entries: [
            {
              action: 'modify',
              path: '/etc/nginx/sites-enabled/default',
              before: { exists: true, sha256: '44bb22dd9911', bytes: 1380 },
              after:  { exists: true, sha256: '88aa11cc7733', bytes: 1492 },
            },
            {
              action: 'create',
              path: '/etc/nginx/conf.d/tls-stapling.conf',
              before: { exists: false, sha256: '', bytes: 0 },
              after:  { exists: true, sha256: '12ef34ab56cd', bytes: 428 },
            },
          ],
        },
        {
          id: 'op-441122330',
          status: 'outcome_unknown',
          updatedAgo: '3h ago',
          updatedISO: '2026-12-06T21:35:00Z',
          digest: '4411223300aabbccddee',
          problem: 'SSH connection dropped while verifying post-restart unit state',
          entries: [
            {
              action: 'restart',
              path: '/etc/systemd/system/worker.service',
              before: { exists: true, sha256: 'aa00bb11cc22', bytes: 612 },
              after:  { exists: true, sha256: 'aa00bb11cc22', bytes: 612 },
            },
          ],
        },
      ],
    };
  }

  function summarize(checks) {
    const sum = { ok: 0, warnings: 0, problems: 0 };
    for (const c of checks) {
      if (c.status === 'problem') sum.problems++;
      else if (c.status === 'warning') sum.warnings++;
      else sum.ok++;
    }
    return sum;
  }

  function defaultDoctorReport(withWarnings) {
    const report = {
      platform: 'darwin/arm64',
      checks: [
        {
          id: 'sandbox.mechanism',
          group: 'Sandbox',
          name: 'Mechanism',
          status: 'ok',
          message: 'seatbelt (darwin 25.5.0), Tier A confinement active',
          nextStep: '',
        },
        {
          id: 'sandbox.mode',
          group: 'Sandbox',
          name: 'Sandbox mode',
          status: 'ok',
          message: 'interactive: preferred (config), unattended: required (always)',
          nextStep: '',
        },
        {
          id: 'sandbox.priv',
          group: 'Sandbox',
          name: 'Privileges & sockets',
          status: 'ok',
          message: 'not root, not in docker group, no reachable container sockets',
          nextStep: '',
        },
        {
          id: 'sandbox.caveat',
          group: 'Sandbox',
          name: 'Tier A caveat',
          status: 'ok',
          message: "ps, top and lsof cannot run in Tier A (setuid binaries and other processes' task information are blocked); run them as approved Tier B commands",
          nextStep: '',
        },
        {
          id: 'sandbox.tcp',
          group: 'Sandbox',
          name: 'Container TCP API',
          status: 'ok',
          message: 'nothing listening on localhost ports 2375 or 2376',
          nextStep: '',
        },
        {
          id: 'config.dir',
          group: 'Configuration & State',
          name: 'Config directory',
          status: 'ok',
          message: '~/.cvkeharness (owner-only 0700)',
          nextStep: '',
        },
        {
          id: 'config.file',
          group: 'Configuration & State',
          name: 'Config file',
          status: withWarnings ? 'problem' : 'ok',
          message: withWarnings
            ? 'API key: ANTHROPIC_API_KEY is not set in this process'
            : '~/.cvkeharness/config.yaml (owner-only 0600, schema v2)',
          nextStep: withWarnings ? 'Press c to open Config › Connection and paste or select an API key.' : '',
        },
        {
          id: 'state.db',
          group: 'Configuration & State',
          name: 'State files',
          status: 'ok',
          message: 'state.db (0600)',
          nextStep: '',
        },
        {
          id: 'daemon.status',
          group: 'Configuration & State',
          name: 'Scheduler daemon',
          status: withWarnings ? 'warning' : 'ok',
          message: withWarnings
            ? 'not running, so 3 scheduled jobs will not fire until it starts'
            : 'running (1 active lease, 0 queued)',
          nextStep: withWarnings ? 'Start it with: cvkeharness daemon run' : '',
        },
        {
          id: 'policy.effective',
          group: 'Security Policy',
          name: 'Effective policy',
          status: 'ok',
          message: 'reasonable (policy_hash: c8a54ba392b2fc0169c8db4b75df9056827a89fcdec319535dd7e61e6d57d361)',
          nextStep: '',
        },
      ],
    };
    report.summary = summarize(report.checks);
    return report;
  }

  function defaultConnectionPage(overrides) {
    const base = {
      open: false,
      mode: 'edit', // 'providers' | 'edit' | 'key' | 'repair'
      provSel: 0,
      keySel: 0,
      repairSel: 0,
      focus: 'primary', // 'provider' | 'key' | 'baseURL' | 'primary' | 'fast' | 'save' | 'discard'
      editingBaseURL: false,
      editBuf: '',
      listOpen: false,
      listRow: 'primary',
      filter: '',
      listIdx: 0,
      envKeys: { openai: false, anthropic: true, openrouter: false, lmstudio: false },
      lmProbed: true,
      lmRunning: true,
      loadErr: '',
      problems: [],
      note: '',
      errNote: '',
      saving: false,
      modelsSt: 'ready', // 'ready' | 'loading' | 'failed' | 'typeonly'
      modelsLine: '',
      saveResult: null, // { tone: ok|warn|danger|muted, text, action, goChat, warn, note }
      orig: {
        providerID: 'anthropic',
        baseURL: '',
        primary: 'claude-sonnet-4-20250514',
        fast: 'claude-haiku-4-5',
        keyMode: 'env', // 'paste' | 'env' | 'file' | 'none'
        envVar: 'ANTHROPIC_API_KEY',
        filePath: '',
        pastedLen: 0,
      },
      draft: null,
    };
    const merged = Object.assign(base, overrides || {});
    if (!merged.draft) {
      merged.draft = Object.assign({}, merged.orig);
    }
    return merged;
  }

  function createBaseState() {
    return {
      activeView: 'chat', // 'chat' | 'approvals' | 'jobs' | 'config'
      status: {
        target: { host: 'web-01', environment: 'staging', verified: true },
        sandbox: { available: true, mechanism: 'seatbelt' },
        taint: [],
        profile: 'reasonable',
        policyHash: 'c8a54ba392b2fc0169c8',
        blocked: false,
        model: 'claude-sonnet-4-20250514',
        conn: 'Working',
      },
      config: {
        path: '~/.cvkeharness/config.yaml',
        loaded: true,
        err: '',
        primary: 'anthropic / claude-sonnet-4-20250514',
        fast: 'anthropic / claude-haiku-4-5',
        connections: 'anthropic (anthropic · env://ANTHROPIC_API_KEY)',
        sandboxInteractive: 'preferred',
        sandboxUnattended: 'required',
        memoryOn: true,
        memoryTarget: 'web-01 (staging)',
        overrides: [],
      },
      chat: {
        block: { kind: 'ready', cause: '' }, // 'ready' | 'not_connected' | 'broken'
        items: defaultChatItems(),
        selectedTool: 1,
        input: '',
        transcriptFocus: false,
        running: false,
        cancelling: false,
        activeToolName: '',
        activeToolSummary: '',
        spinFrame: 0,
        scrollOffset: 0,
        follow: true,
        hasNewOutput: false,
        editNote: false,
        hold: false,
        holdNote: false,
        cancelText: '',
        paletteSel: 0,
        paletteDismissed: false,
        usage: { inputTokens: 1240, outputTokens: 86 },
      },
      approvals: {
        items: [makeTier1Approval(15), makeTier2Approval(10)], // session source; Jobs blocked work is aggregated in pendingApprovals()
        selected: 0,
      },
      jobs: {
        section: 0, // 0: jobs, 1: blocked, 2: recovery
        sel: [0, 0, 0],
        notice: '',
        snap: defaultJobsSnapshot(),
      },
      configView: {
        scroll: 0,
        notice: '',
        doctorState: 'ready', // 'ready' | 'loading' | 'never'
        verifiedSecrets: false,
        report: defaultDoctorReport(false),
        showPassing: false,
        picker: { open: false, selected: 1 },
        conn: defaultConnectionPage({ open: false }),
      },
      inline: null, // { type: 'help', scroll } | { type: 'inspect', op, scroll }
      modals: [],
    };
  }

  const SCENARIOS = [
    {
      id: 'active_chat',
      label: '1 Chat · Tools & Stream',
      build() {
        return createBaseState();
      },
    },
    {
      id: 'not_connected',
      label: 'First Launch (Not Set Up)',
      build() {
        const s = createBaseState();
        s.status.conn = 'NotSetUp';
        s.status.model = '';
        s.status.target = { host: 'Glebs-MacBook-Pro', environment: '', verified: false };
        s.chat.items = [];
        s.chat.usage = { inputTokens: 0, outputTokens: 0 };
        s.chat.block = { kind: 'not_connected', cause: '' };
        s.approvals.items = [];
        s.jobs.snap.blocked = [];
        s.config.loaded = false;
        s.configView.conn = defaultConnectionPage({
          open: false,
          mode: 'providers',
          orig: { providerID: '', baseURL: '', primary: '', fast: '', keyMode: 'none', envVar: '', filePath: '', pastedLen: 0 },
        });
        return s;
      },
    },
    {
      id: 'broken_conn',
      label: 'Chat · Broken Connection',
      build() {
        const s = createBaseState();
        s.status.conn = 'Broken';
        s.status.model = '';
        s.chat.block = {
          kind: 'broken',
          cause: "API key: ANTHROPIC_API_KEY isn't set in this process",
        };
        s.chat.items = [
          { kind: 'user', text: 'what is the uptime of this machine?' },
          { kind: 'assistant', text: 'This machine has been up for 29 days.' },
        ];
        s.approvals.items = [];
        return s;
      },
    },
    {
      id: 'prod_tainted',
      label: 'PROD · Tainted · Unconfined',
      build() {
        const s = createBaseState();
        s.status.target = { host: 'prod-db-01', environment: 'prod', verified: true };
        s.status.sandbox = { available: false, mechanism: '' };
        s.status.taint = [
          { label: 'web_fetch:status.example.com' },
          { label: 'log_inspect:/var/log/postgres/error.log' },
        ];
        s.status.profile = 'extra_strict';
        s.status.policyHash = '9a11e402bc713e88d2f4';
        s.status.model = 'gpt-5';
        s.chat.items = [
          { kind: 'notice', text: 'Sandbox off (unconfined): Landlock is unavailable, so reads require approval.' },
          { kind: 'user', text: 'Inspect service and clean root' },
          {
            kind: 'tool',
            tool: {
              callID: 'tc-f1',
              name: 'shell',
              summary: 'systemctl status nginx',
              confinement: 'confined',
              decision: 'allow',
              status: 'failed',
              detail: 'exit status 1',
              bytes: 184,
              lines: 3,
              truncated: false,
              running: false,
              expanded: false,
              taint: '',
            },
          },
          {
            kind: 'tool',
            tool: {
              callID: 'tc-f2',
              name: 'shell',
              summary: 'rm -rf /etc/nginx',
              confinement: 'unconfined',
              decision: 'deny',
              status: 'denied',
              detail: 'filesystem.delete denied by extra_strict',
              bytes: 0,
              lines: 0,
              truncated: false,
              running: false,
              expanded: false,
              taint: '',
            },
          },
        ];
        s.chat.selectedTool = 0;
        return s;
      },
    },
    {
      id: 'approval_tier1',
      label: 'Modal · Tier 1 Approval',
      build() {
        const s = createBaseState();
        s.modals.push({
          type: 'approval',
          pending: makeTier1Approval(15),
          scroll: 0,
          effectsExpanded: false,
          taintExpanded: false,
          input: '',
          pasteRefused: false,
          seenLines: {},
          seenAll: true,
        });
        return s;
      },
    },
    {
      id: 'approval_tier2',
      label: 'Modal · Tier 2 PROD Diff',
      build() {
        const s = createBaseState();
        s.status.target = { host: 'prod-db-01', environment: 'prod', verified: true };
        s.status.taint = [{ label: 'web_fetch:release-notes.example.org' }];
        s.modals.push({
          type: 'approval',
          pending: makeTier2Approval(10),
          scroll: 0,
          effectsExpanded: false,
          taintExpanded: false,
          input: '',
          pasteRefused: false,
          seenLines: {},
          seenAll: false,
        });
        return s;
      },
    },
    {
      id: 'approvals_tab',
      label: '2 Approvals Queue',
      build() {
        const s = createBaseState();
        s.activeView = 'approvals';
        return s;
      },
    },
    {
      id: 'jobs_view',
      label: '3 Jobs & Recovery',
      build() {
        const s = createBaseState();
        s.activeView = 'jobs';
        return s;
      },
    },
    {
      id: 'config_doctor',
      label: '4 Config & Doctor',
      build() {
        const s = createBaseState();
        s.activeView = 'config';
        s.configView.report = defaultDoctorReport(true);
        return s;
      },
    },
    {
      id: 'conn_providers',
      label: 'Connection › Providers',
      build() {
        const s = createBaseState();
        s.activeView = 'config';
        s.configView.conn = defaultConnectionPage({
          open: true,
          mode: 'providers',
          provSel: 0,
        });
        return s;
      },
    },
    {
      id: 'conn_edit',
      label: 'Connection › Model Picker',
      build() {
        const s = createBaseState();
        s.activeView = 'config';
        s.configView.conn = defaultConnectionPage({
          open: true,
          mode: 'edit',
          focus: 'primary',
          listOpen: true,
          listRow: 'primary',
          filter: 'sonnet-4',
          listIdx: 0,
        });
        return s;
      },
    },
    {
      id: 'conn_key',
      label: 'Connection › API Key',
      build() {
        const s = createBaseState();
        s.activeView = 'config';
        const conn = defaultConnectionPage({
          open: true,
          mode: 'key',
          keySel: 0,
        });
        conn.draft.keyMode = 'paste';
        conn.draft.pastedLen = 31;
        conn.envKeys.anthropic = false;
        s.configView.conn = conn;
        return s;
      },
    },
    {
      id: 'conn_repair',
      label: 'Connection › YAML Repair',
      build() {
        const s = createBaseState();
        s.activeView = 'config';
        s.configView.conn = defaultConnectionPage({
          open: true,
          mode: 'repair',
          loadErr: 'line 2: invalid YAML syntax',
          repairSel: 0,
        });
        return s;
      },
    },
  ];

  return {
    CONN_STATES,
    PROVIDERS,
    SECURITY_PROFILES,
    HELP_SECTIONS,
    HELP_ENTRIES,
    SLASH_COMMANDS,
    SCENARIOS,
    createBaseState,
    makeTier1Approval,
    makeTier2Approval,
    makeRecoveryApproval,
    makeJobApproval,
    makeEdgeApproval,
    pendingForBlocked,
    pendingApprovals,
    providerByID,
    LEGACY_CODEX,
    defaultDoctorReport,
    summarize,
    defaultConnectionPage,
  };
})();
