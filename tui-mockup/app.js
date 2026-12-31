// Interactive TUI simulator controller: keyboard/mouse routing, simulated agent streaming, and workbench controls.

(function () {
  'use strict';

  const DATA = window.TUI_DATA;
  const RENDER = window.TUI_RENDER;

  const VIEW_ORDER = ['chat', 'approvals', 'jobs', 'config'];

  const app = {
    cols: 100,
    rows: 30,
    theme: 'dark', // 'dark' | 'light' | 'plain'
    grid: false,
    fontSize: 13,
    activeScenario: 'active_chat',
    state: DATA.createBaseState(),
    termFocused: true,
    streamTimers: [],
    saveOutcome: 'ok',
    spinInterval: null,
    logs: [],
  };

  // ---------- DOM Elements ----------

  const elScreen = document.getElementById('term-screen');
  const elTermWin = document.getElementById('term-window');
  const elTitleText = document.getElementById('term-title-text');
  const elFocusBadge = document.getElementById('term-focus-badge');
  const elColRuler = document.getElementById('term-col-ruler');
  const elRowRuler = document.getElementById('term-row-ruler');
  const elScenarios = document.getElementById('wb-scenarios');
  const elSidebar = document.getElementById('wb-sidebar');
  const elLog = document.getElementById('sb-log');
  const elSwatches = document.getElementById('sb-swatches');

  // ---------- Logging ----------

  function logEvent(msg) {
    const t = new Date().toTimeString().slice(0, 8);
    app.logs.unshift(`[${t}] ${msg}`);
    if (app.logs.length > 30) app.logs.pop();
    if (elLog) elLog.textContent = app.logs.join('\n');
  }

  // My Design Language tokens, in the order internal/tui/styles.go declares them.
  const THEME_TOKENS = [
    ['bg', '--tui-bg'],
    ['surface', '--tui-surface'],
    ['surfaceHi', '--tui-surface-hi'],
    ['sunken', '--tui-sunken'],
    ['border', '--tui-border'],
    ['borderControl', '--tui-border-control'],
    ['fg', '--tui-fg'],
    ['muted', '--tui-muted'],
    ['subtle', '--tui-subtle'],
    ['accent', '--tui-accent'],
    ['accentInk', '--tui-accent-ink'],
    ['accentSubtle', '--tui-accent-subtle'],
    ['ok', '--tui-ok'],
    ['okSubtle', '--tui-ok-subtle'],
    ['warn', '--tui-warn'],
    ['warnSubtle', '--tui-warn-subtle'],
    ['err', '--tui-err'],
    ['errSubtle', '--tui-err-subtle'],
    ['apricot', '--tui-apricot'],
    ['selBg', '--tui-sel-bg'],
    ['alertBg', '--tui-alert-bg'],
    ['alertFg', '--tui-alert-fg'],
  ];

  // ---------- Geometry & Rulers ----------

  function applyGeometry() {
    const root = document.documentElement;
    root.style.setProperty('--cols', String(app.cols));
    root.style.setProperty('--rows', String(app.rows));
    root.style.setProperty('--term-font-size', app.fontSize + 'px');
    root.style.setProperty('--term-lh', Math.round(app.fontSize * 1.38) + 'px');
    root.setAttribute('data-theme', app.theme);
    elTermWin.setAttribute('data-grid', app.grid ? 'on' : 'off');
    elTitleText.textContent = `cvkeharness tui · ${app.cols}×${app.rows} (${app.theme === 'plain' ? 'NO_COLOR=1' : app.theme})`;

    // Build column & row rulers
    let colLine = '';
    for (let c = 1; c <= app.cols; c++) {
      if (c === 1) colLine += '1';
      else if (c % 10 === 0) {
        const lbl = String(c);
        colLine = colLine.slice(0, Math.max(0, colLine.length - (lbl.length - 1))) + lbl;
      } else if (c % 5 === 0) colLine += '·';
      else colLine += ' ';
    }
    elColRuler.textContent = colLine.slice(0, app.cols);

    const rowLines = [];
    for (let r = 1; r <= app.rows; r++) rowLines.push(String(r).padStart(2, ' '));
    elRowRuler.textContent = rowLines.join('\n');

    document.querySelectorAll('[data-size]').forEach((btn) => {
      btn.classList.toggle('active', btn.getAttribute('data-size') === `${app.cols}x${app.rows}`);
    });
    document.querySelectorAll('[data-theme-btn]').forEach((btn) => {
      btn.classList.toggle('active', btn.getAttribute('data-theme-btn') === app.theme);
    });
    const inCols = document.getElementById('sb-cols');
    const inRows = document.getElementById('sb-rows');
    if (inCols) inCols.value = app.cols;
    if (inRows) inRows.value = app.rows;
    renderSwatches();
  }

  function renderSwatches() {
    if (!elSwatches) return;
    const cs = getComputedStyle(document.documentElement);
    elSwatches.innerHTML = THEME_TOKENS
      .map(([name, varName]) => {
        const val = cs.getPropertyValue(varName).trim();
        return `<div class="swatch-item"><span class="swatch-dot" style="background:${val}"></span><span>${name} ${val}</span></div>`;
      })
      .join('');
  }

  // ---------- Render Loop ----------

  function render() {
    const plain = app.theme === 'plain';
    const frame = RENDER.renderFrame(app.state, app.cols, app.rows, plain);
    elScreen.innerHTML = RENDER.frameToHTML(frame);
    elTermWin.classList.toggle('focused', app.termFocused);
    elFocusBadge.textContent = app.termFocused ? 'Keyboard active' : 'Click to focus';
    syncSidebarFromState();
  }

  function syncSidebarFromState() {
    const s = app.state;
    const setVal = (id, val) => {
      const el = document.getElementById(id);
      if (el && document.activeElement !== el) el.value = val;
    };
    const tKey =
      s.status.target.environment === 'prod'
        ? 'prod'
        : s.status.target.verified
          ? 'staging'
          : 'unverified';
    setVal('sb-target', tKey);
    setVal('sb-sandbox', s.status.sandbox.available ? s.status.sandbox.mechanism || 'seatbelt' : 'unconfined');
    setVal('sb-taint', s.status.taint.length === 0 ? 'clean' : s.status.taint.length === 1 ? 'one' : 'many');
    setVal('sb-profile', s.status.blocked ? 'blocked' : s.status.profile);
    setVal('sb-conn', s.status.conn);
    setVal('sb-daemon', s.jobs.snap.daemonRunning ? 'running' : 'stopped');
  }

  // ---------- Scenario Loading ----------

  function loadScenario(id) {
    stopStream();
    const sc = DATA.SCENARIOS.find((x) => x.id === id) || DATA.SCENARIOS[0];
    app.activeScenario = sc.id;
    app.state = sc.build();
    app.state.configView.conn.simOutcome = app.saveOutcome;
    document.querySelectorAll('.scenario-chip').forEach((ch) => {
      ch.classList.toggle('active', ch.getAttribute('data-scenario') === sc.id);
    });
    logEvent('Loaded scenario: ' + sc.label);
    render();
  }

  // ---------- Streaming Turn Simulation ----------

  function stopStream() {
    app.streamTimers.forEach((id) => clearTimeout(id));
    app.streamTimers = [];
    if (app.spinInterval) {
      clearInterval(app.spinInterval);
      app.spinInterval = null;
    }
    app.state.chat.running = false;
    app.state.chat.cancelling = false;
    app.state.chat.activeToolName = '';
    app.state.chat.activeToolSummary = '';
  }

  function startSimulatedTurn(prompt) {
    const c = app.state.chat;
    if (c.running) return;
    c.items.push({ kind: 'user', text: prompt });
    c.follow = true;
    c.running = true;
    c.cancelling = false;
    c.activeToolName = '';
    c.activeToolSummary = '';
    logEvent('Submitted prompt: ' + prompt.slice(0, 48));
    render();

    app.spinInterval = setInterval(() => {
      app.state.chat.spinFrame = (app.state.chat.spinFrame + 1) % 840;
      render();
    }, 100);

    const schedule = (ms, fn) => {
      const id = setTimeout(() => {
        if (!app.state.chat.running || app.state.chat.cancelling) return;
        fn();
        if (!app.state.chat.follow) app.state.chat.hasNewOutput = true;
        render();
      }, ms);
      app.streamTimers.push(id);
    };

    const lower = prompt.toLowerCase();
    const needsApproval = lower.includes('restart') || lower.includes('delete') || lower.includes('deploy') || lower.includes('upgrade');

    schedule(550, () => {
      const tool = {
        callID: 'tc-' + Date.now(),
        name: 'shell',
        summary: 'systemctl status nginx --no-pager',
        confinement: app.state.status.sandbox.available ? 'confined' : 'unconfined',
        decision: 'allow',
        unapproved: '',
        status: 'ok',
        detail: '',
        bytes: 0,
        lines: 0,
        truncated: false,
        running: true,
        expanded: false,
        taint: '',
      };
      c.items.push({ kind: 'tool', tool });
      const toolCount = c.items.filter((x) => x.kind === 'tool').length;
      c.selectedTool = toolCount - 1;
      c.activeToolName = tool.name;
      c.activeToolSummary = tool.summary;
    });

    schedule(1400, () => {
      const tools = c.items.filter((x) => x.kind === 'tool');
      const last = tools[tools.length - 1];
      if (last) {
        last.tool.running = false;
        last.tool.status = 'ok';
        last.tool.bytes = 948;
        last.tool.lines = 19;
      }
      c.activeToolName = '';
      c.activeToolSummary = '';
    });

    const chunks = needsApproval
      ? [
          'I inspected the live unit status inside the read-only sandbox. ',
          'Applying the requested change modifies system state, so I have prepared an Effect Card for your approval.',
        ]
      : [
          'Checked the host state inside the read-only sandbox. ',
          'All worker processes are healthy (active, 4 workers, 68 MiB RSS) and no configuration syntax errors were found.\n',
          'Tip: try `/tier1`, `/tier2`, or ask me to "restart nginx" to test the approval modal flow.',
        ];

    let delay = 1750;
    chunks.forEach((chunk) => {
      schedule(delay, () => {
        const last = c.items[c.items.length - 1];
        if (last && last.kind === 'assistant') last.text += chunk;
        else c.items.push({ kind: 'assistant', text: chunk });
        c.usage.outputTokens += Math.max(8, Math.round(chunk.length / 4));
      });
      delay += 450;
    });

    schedule(delay + 150, () => {
      c.usage.inputTokens += 320 + prompt.length;
      stopStream();
      if (needsApproval) {
        triggerApprovalModal(lower.includes('prod') || lower.includes('delete') ? 2 : 1);
      }
      render();
    });
  }

  // Mirrors SetRunning(true, true): the turn shows "Cancelling turn." until the agent unwinds.
  function cancelTurn() {
    const c = app.state.chat;
    if (!c.running || c.cancelling) return;
    c.cancelling = true;
    logEvent('Cancelling turn…');
    render();
    const id = setTimeout(() => {
      c.items.forEach((it) => {
        if (it.kind === 'tool' && it.tool.running) {
          it.tool.running = false;
          it.tool.status = 'cancelled';
        }
      });
      stopStream();
      c.items.push({ kind: 'notice', text: 'Turn cancelled.' });
      if (!c.follow) c.hasNewOutput = true;
      logEvent('Turn cancelled');
      render();
    }, 900);
    app.streamTimers.push(id);
  }

  // ---------- Approval & Modal Helpers ----------

  function pendingList() {
    return DATA.pendingApprovals(app.state);
  }

  function triggerApprovalModal(tier) {
    const pending = tier === 2 ? DATA.makeTier2Approval(10) : DATA.makeTier1Approval(15);
    if (!app.state.approvals.items.some((x) => x.id === pending.id)) {
      app.state.approvals.items.unshift(pending);
    }
    openApprovalModal(pending);
  }

  function openApprovalModal(pending) {
    const isTier2 = pending.request.card.tier === 2;
    app.state.modals.push({
      type: 'approval',
      pending,
      scroll: 0,
      effectsExpanded: false,
      taintExpanded: false,
      input: '',
      pasteRefused: false,
      seenLines: null,
      seenLayout: '',
      seenAll: !isTier2,
      unseen: 0,
      scrollToEnd: false,
    });
    logEvent(`Opened Tier ${pending.request.card.tier} Effect Card (${pending.request.card.action})`);
    render();
  }

  function resolveApprovalModal(modal, outcome) {
    app.state.modals.pop();
    const reqID = modal.pending.id;
    const action = modal.pending.request.card.action;
    if (outcome !== 'cancelled') {
      app.state.approvals.items = app.state.approvals.items.filter((x) => x.id !== reqID);
      app.state.jobs.snap.blocked = app.state.jobs.snap.blocked.filter((x) => x.approval.id !== reqID);
    }
    const label = outcome === 'approved' ? 'approved once' : outcome === 'cancelled' ? 'cancelled' : 'rejected';
    const existing = app.state.chat.items.find((it) => it.kind === 'approval' && it.approval.reqID === reqID);
    if (existing) existing.approval.outcome = label;
    else app.state.chat.items.push({ kind: 'approval', approval: { reqID, action, outcome: label } });
    if (app.state.activeView === 'jobs') {
      app.state.jobs.notice = outcome === 'approved' ? 'Approved once; run queued for replay.' : 'Rejected scheduled approval.';
    }
    logEvent(`Approval ${action}: ${label}`);
    render();
  }

  function openConnectionPage() {
    app.state.activeView = 'config';
    const conn = app.state.configView.conn;
    conn.open = true;
    conn.mode = app.state.config.loaded && !app.state.config.err ? 'edit' : app.state.config.err ? 'repair' : 'providers';
    if (conn.mode === 'repair' && !conn.loadErr) conn.loadErr = app.state.config.err;
    conn.listOpen = false;
    conn.editingBaseURL = false;
    conn.saveResult = null;
    logEvent('Opened Config › Connection');
    render();
  }

  function openProfilePicker(toggle) {
    const s = app.state;
    s.inline = null;
    s.activeView = 'config';
    s.configView.conn.open = false;
    if (!s.config.loaded) {
      s.configView.notice = 'Error: No config loaded yet. Press c to connect a model first.';
      render();
      return;
    }
    const cur = s.status.profile;
    const idx = Math.max(0, DATA.SECURITY_PROFILES.findIndex((p) => p.id === cur));
    const pk = s.configView.picker || (s.configView.picker = { open: false, selected: idx });
    if (toggle && pk.open) pk.open = false;
    else {
      pk.open = true;
      pk.selected = idx;
    }
    render();
  }

  function openHelp() {
    app.state.inline = { type: 'help', scroll: 0 };
  }

  function toggleHelp() {
    if (app.state.inline && app.state.inline.type === 'help') app.state.inline = null;
    else openHelp();
  }

  function openInspect(op) {
    app.state.inline = { type: 'inspect', op, scroll: 0 };
  }

  function switchView(v) {
    app.state.inline = null;
    app.state.activeView = v;
  }

  function openConfirmProfile(chosen) {
    const oldProf = app.state.status.profile;
    const overrides = (app.state.config.overrides || []).slice().sort();
    const oldTitle = (DATA.SECURITY_PROFILES.find((p) => p.id === oldProf) || { title: oldProf }).title;
    if (chosen.id === oldProf && overrides.length === 0) {
      app.state.configView.notice = `${chosen.title} is already the current profile.`;
      return;
    }
    const lines = [`From ${oldTitle} to ${chosen.title}.`, chosen.description, ''];
    if (overrides.length > 0) {
      lines.push(`Custom overrides that will be cleared (${overrides.length}):`);
      overrides.forEach((o) => lines.push('  • ' + o));
      lines.push('');
    }
    app.state.modals.push({
      type: 'confirm',
      title: 'Change security profile?',
      confirmLabel: 'Change profile',
      lines: [
        ...lines,
        `The policy hash changes: ${app.state.status.policyHash.slice(0, 12)} → ${chosen.hash.slice(0, 12)}`,
        '2 scheduled jobs are pinned to the old hash and will need: cvkeharness jobs repin',
        'A running scheduler daemon stops until you run: cvkeharness policy ack',
        'This session is rebuilt so the new policy applies from the next turn.',
      ],
      onConfirm() {
        app.state.config.overrides = [];
        app.state.status.profile = chosen.id;
        app.state.status.policyHash = chosen.hash;
        app.state.status.blocked = false;
        app.state.configView.notice = `Saved security profile ${chosen.title} (policy ${chosen.hash.slice(0, 12)}).`;
        app.state.chat.items.push({
          kind: 'notice',
          text: `Security profile changed: ${chosen.title} (policy ${chosen.hash.slice(0, 12)}) is now enforced.`,
        });
        logEvent('Profile changed to ' + chosen.id);
      },
    });
  }

  // ---------- Keyboard Dispatcher (mirrors shell.go + views) ----------

  function activeCapturesInput() {
    const s = app.state;
    if (s.activeView === 'chat') return !s.chat.transcriptFocus && s.chat.input.length > 0;
    if (s.activeView === 'config' && s.configView.conn.open) {
      const p = s.configView.conn;
      return p.mode === 'key' || (p.mode === 'edit' && (p.listOpen || p.editingBaseURL));
    }
    if (s.modals.length === 0 && s.inline) return false;
    return false;
  }

  function handleKeyDown(e) {
    if (!app.termFocused) return;
    if (e.metaKey) return; // allow browser Cmd+R / Cmd+C etc.

    const key = e.key;
    const ctrl = e.ctrlKey;
    const alt = e.altKey;
    const shift = e.shiftKey;

    // Prevent browser default scrolling/tabbing while terminal has focus
    if (
      ['Tab', 'ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight', 'PageUp', 'PageDown', 'Home', 'End', 'F1', ' ', 'Backspace', '/', "'"].includes(key) ||
      (ctrl && ['c', 'e', 'g', 'j', 'n', 'p', 'r', 't', 'u', 'd', '/'].includes(key.toLowerCase())) ||
      (alt && ['1', '2', '3', '4', 'Enter'].includes(key))
    ) {
      e.preventDefault();
    }

    const s = app.state;

    // 1. Top modal (Effect Card or confirmation) intercepts all keys
    if (s.modals.length > 0) {
      handleModalKey(s.modals[s.modals.length - 1], key, ctrl, alt, shift);
      render();
      return;
    }

    // 2. Global keys (mirrors shell.go handleGlobalKey)
    if (ctrl && key.toLowerCase() === 'c') {
      if (s.chat.running) cancelTurn();
      else logEvent('Ctrl+C pressed (in real TUI, exits app)');
      render();
      return;
    }
    if (key === 'Escape' && s.chat.running && s.activeView === 'chat' && !s.inline) {
      cancelTurn();
      return;
    }
    if (key === 'Tab') {
      const idx = VIEW_ORDER.indexOf(s.activeView);
      switchView(VIEW_ORDER[(idx + (shift ? -1 : 1) + VIEW_ORDER.length) % VIEW_ORDER.length]);
      render();
      return;
    }
    // Silent aliases for external keyboards (never advertised): Alt+1-4, F1.
    if (alt && ['1', '2', '3', '4'].includes(key)) {
      switchView(VIEW_ORDER[Number(key) - 1]);
      render();
      return;
    }
    if (key === 'F1' || (ctrl && key === '/')) {
      toggleHelp();
      render();
      return;
    }

    // 3. Inline views (Help, Recovery inspect) take the body until closed
    if (s.inline) {
      if (!ctrl && ['1', '2', '3', '4'].includes(key)) switchView(VIEW_ORDER[Number(key) - 1]);
      else handleInlineKey(s.inline, key, ctrl);
      render();
      return;
    }

    if (!activeCapturesInput() && !ctrl && !alt) {
      if (['1', '2', '3', '4'].includes(key)) {
        switchView(VIEW_ORDER[Number(key) - 1]);
        render();
        return;
      }
      if (key === 'c' && s.activeView !== 'chat' && !(s.activeView === 'config' && s.configView.conn.open)) {
        openConnectionPage();
        return;
      }
      if (key === '?' && !(s.activeView === 'config' && s.configView.conn.open && s.configView.conn.mode === 'key')) {
        toggleHelp();
        render();
        return;
      }
      if (key === 'q' && !s.chat.running && !(s.configView.picker && s.configView.picker.open && s.activeView === 'config')) {
        logEvent('q pressed (in real TUI, quits cleanly)');
        return;
      }
    }

    // 3. Active View Keys
    if (s.activeView === 'chat') handleChatKey(key, ctrl, alt, shift);
    else if (s.activeView === 'approvals') handleApprovalsKey(key);
    else if (s.activeView === 'jobs') handleJobsKey(key);
    else if (s.activeView === 'config') handleConfigKey(key, ctrl);
    render();
  }

  function handleInlineKey(v, key, ctrl) {
    const half = Math.max(1, Math.floor((v.bodyH || 10) / 2));
    const max = v.maxScroll || 0;
    const k = key.toLowerCase();
    if (key === 'ArrowUp' || key === 'k') v.scroll = Math.max(0, (v.scroll || 0) - 1);
    else if (key === 'ArrowDown' || key === 'j') v.scroll = Math.min(max, (v.scroll || 0) + 1);
    else if ((ctrl && k === 'u') || key === 'PageUp') v.scroll = Math.max(0, (v.scroll || 0) - half);
    else if ((ctrl && k === 'd') || key === 'PageDown' || key === ' ') v.scroll = Math.min(max, (v.scroll || 0) + half);
    else if (key === 'g' || key === 'Home') v.scroll = 0;
    else if (key === 'G' || key === 'End') v.scroll = max;
    else if (key === 'Escape' || key === 'q' || (v.type === 'help' && key === '?') || (v.type === 'inspect' && (key === 'Enter' || key === 'i'))) {
      app.state.inline = null;
    } else if (v.type === 'inspect' && key === 'R') {
      app.state.inline = null;
      openApprovalModal(DATA.makeRecoveryApproval());
    }
  }

  function handleModalKey(m, key, ctrl) {
    if (m.type === 'confirm') {
      if (key === 'y' || key === 'Y' || key === 'Enter') {
        if (m.clipped) return;
        app.state.modals.pop();
        if (m.onConfirm) m.onConfirm();
      } else if (key === 'n' || key === 'N' || key === 'Escape') {
        app.state.modals.pop();
      }
      return;
    }
    if (m.type === 'approval') {
      const card = m.pending.request.card;
      if (key === 'Escape' || (ctrl && key.toLowerCase() === 'c')) {
        resolveApprovalModal(m, 'cancelled');
        return;
      }
      const expired = RENDER.approvalExpired(m.pending);
      const blocked = !!String(m.pending.blockedReason || '').trim();
      const isCtrlR = ctrl && key.toLowerCase() === 'r';
      if (m.tooSmall) {
        const rejectKey = isCtrlR || (!ctrl && (key === 'r' || key === 'n'));
        if (!rejectKey) return;
        if (!isCtrlR && card.tier === 2 && card.salientTarget && !expired && !blocked) return;
        resolveApprovalModal(m, 'rejected');
        return;
      }
      const half = Math.max(1, Math.floor((m.lastBodyH || 6) / 2));
      const k = key.toLowerCase();
      if (key === 'ArrowUp') { m.scroll = Math.max(0, m.scroll - 1); m.scrollToEnd = false; return; }
      if (key === 'ArrowDown') { m.scroll = Math.min(m.maxScroll || 0, m.scroll + 1); m.scrollToEnd = false; return; }
      if ((ctrl && k === 'u') || key === 'PageUp') { m.scroll = Math.max(0, m.scroll - half); m.scrollToEnd = false; return; }
      if ((ctrl && k === 'd') || key === 'PageDown') { m.scroll = Math.min(m.maxScroll || 0, m.scroll + half); m.scrollToEnd = false; return; }
      if (key === ' ' && card.tier !== 2) { m.scroll = Math.min(m.maxScroll || 0, m.scroll + half); m.scrollToEnd = false; return; }
      if (key === 'Home') { m.scroll = 0; m.scrollToEnd = false; return; }
      if (key === 'End') { m.scrollToEnd = true; return; }
      if (ctrl && key.toLowerCase() === 'e') { m.effectsExpanded = !m.effectsExpanded; return; }
      if (ctrl && key.toLowerCase() === 't') { m.taintExpanded = !m.taintExpanded; return; }

      if (expired) {
        if (['a', 'r', 'n', 'Enter'].includes(key) || isCtrlR) resolveApprovalModal(m, 'rejected');
        return;
      }
      if (blocked) {
        if (['r', 'n', 'Enter'].includes(key) || isCtrlR) resolveApprovalModal(m, 'rejected');
        return;
      }
      if (card.tier !== 2) {
        if (key === 'a' && !ctrl) resolveApprovalModal(m, 'approved');
        else if (key.length === 1 || key === 'Enter' || isCtrlR) resolveApprovalModal(m, 'rejected');
        return;
      }
      if (!card.salientTarget) {
        if (['r', 'n', 'Enter'].includes(key) || isCtrlR) resolveApprovalModal(m, 'rejected');
        return;
      }
      // Tier 2 re-type flow
      m.pasteRefused = false;
      if (ctrl && key.toLowerCase() === 'r') { resolveApprovalModal(m, 'rejected'); return; }
      if (key === 'Backspace') { m.input = m.input.slice(0, -1); return; }
      if (key === 'Enter') {
        if (m.input === card.salientTarget && m.seenAll) resolveApprovalModal(m, 'approved');
        return;
      }
      if (key.length === 1 && !ctrl) {
        if (m.input.length < 128) m.input += key;
      }
    }
  }

  // Mirrors ChatView.scrollBy: follow resumes once the bottom is reached.
  function scrollChat(delta) {
    const c = app.state.chat;
    const maxOff = c._maxOff || 0;
    const base = c.follow ? maxOff : c.scrollOffset;
    c.scrollOffset = Math.min(Math.max(0, base + delta), maxOff);
    c.follow = c.scrollOffset >= maxOff;
    if (c.follow) c.hasNewOutput = false;
  }

  function selectTool(tools, delta) {
    const c = app.state.chat;
    if (tools.length === 0) return;
    if (c.selectedTool < 0) c.selectedTool = tools.length - 1;
    else c.selectedTool = Math.min(Math.max(0, c.selectedTool + delta), tools.length - 1);
    c.revealTool = true;
  }

  function submitChat(raw) {
    const s = app.state;
    const c = s.chat;
    const blocked = c.block.kind !== 'ready';
    if (raw === '/connect' || (raw === '' && blocked)) {
      c.input = '';
      openConnectionPage();
      return;
    }
    if (!raw) return;
    if (c.hold && raw !== '/exit' && raw !== '/quit' && raw !== '/clear') {
      c.holdNote = true;
      return;
    }
    c.input = '';
    c.paletteSel = 0;
    c.paletteDismissed = false;
    if (raw === '/help') { openHelp(); return; }
    if (raw === '/approvals') { switchView('approvals'); return; }
    if (raw === '/jobs') { switchView('jobs'); return; }
    if (raw === '/config') { switchView('config'); return; }
    if (raw === '/clear') {
      c.items = [{ kind: 'notice', text: 'Cleared the display. Session history is kept.' }];
      c.selectedTool = -1;
      return;
    }
    if (raw === '/exit' || raw === '/quit') {
      logEvent(raw + ' entered (in real TUI, exits)');
      c.items.push({ kind: 'notice', text: 'Exit requested. The web mockup stays open.' });
      return;
    }
    if (raw === '/tier1') { triggerApprovalModal(1); return; }
    if (raw === '/tier2') { triggerApprovalModal(2); return; }
    if (raw === '/error') { c.items.push({ kind: 'error', text: 'provider request failed: HTTP 429 rate_limit_exceeded' }); return; }
    if (blocked) return;
    startSimulatedTurn(raw);
  }

  function handleChatKey(key, ctrl, alt, shift) {
    const c = app.state.chat;
    const tools = c.items.filter((x) => x.kind === 'tool');
    const k = key.toLowerCase();

    const half = Math.max(1, Math.floor((c._vh || 8) / 2));
    if ((ctrl && k === 'u') || key === 'PageUp') { scrollChat(-half); return; }
    if ((ctrl && k === 'd') || key === 'PageDown') { scrollChat(half); return; }
    if ((ctrl && k === 'g') || key === 'End') {
      c.follow = true;
      c.hasNewOutput = false;
      return;
    }
    if (ctrl && (k === 'p' || k === 'n')) {
      selectTool(tools, k === 'p' ? -1 : 1);
      return;
    }
    if (ctrl && k === 'e') {
      if (tools.length > 0) {
        const idx = c.selectedTool < 0 ? tools.length - 1 : c.selectedTool;
        tools[idx].tool.expanded = !tools[idx].tool.expanded;
      }
      return;
    }

    if (c.running || c.transcriptFocus) {
      if (key === 'ArrowUp' || key === 'k') scrollChat(-1);
      else if (key === 'ArrowDown' || key === 'j') scrollChat(1);
      else if (key === 'g' || key === 'Home') scrollChat(-Infinity);
      else if (key === 'G') { c.follow = true; c.hasNewOutput = false; }
      else if (key === '[' || key === ']') selectTool(tools, key === '[' ? -1 : 1);
      else if (['e', ' ', 'Enter'].includes(key)) {
        if (tools.length > 0) {
          const idx = c.selectedTool < 0 ? tools.length - 1 : c.selectedTool;
          tools[idx].tool.expanded = !tools[idx].tool.expanded;
        }
      } else if ((key === 'i' || key === 'Escape') && !c.running) {
        c.transcriptFocus = false;
      }
      return;
    }

    // Inline slash palette: ↑↓ choose, Enter runs, Esc dismisses (focus stays in the composer).
    if (RENDER.paletteOpen(app.state)) {
      const matches = RENDER.slashMatches(c.input);
      const sel = Math.min(Math.max(0, c.paletteSel || 0), matches.length - 1);
      if (key === 'ArrowUp') { c.paletteSel = Math.max(0, sel - 1); return; }
      if (key === 'ArrowDown') { c.paletteSel = Math.min(matches.length - 1, sel + 1); return; }
      if (key === 'Escape') { c.paletteDismissed = true; return; }
      if (key === 'Enter' && !shift && !alt) {
        const exact = matches.find((m) => m.cmd === c.input.trim());
        submitChat((exact || matches[sel]).cmd);
        return;
      }
    }

    const empty = c.input === '';
    if (key === 'Escape') { c.transcriptFocus = true; return; }
    if ((key === '[' || key === ']') && empty) {
      selectTool(tools, key === '[' ? -1 : 1);
      return;
    }
    if (key === 'e' && empty) {
      if (c.block.kind === 'not_connected') { c.editNote = true; return; }
      if (tools.length > 0) {
        const idx = c.selectedTool < 0 ? tools.length - 1 : c.selectedTool;
        tools[idx].tool.expanded = !tools[idx].tool.expanded;
        return;
      }
    }
    if ((ctrl && k === 'j') || (alt && key === 'Enter') || (shift && key === 'Enter')) {
      if (c.block.kind === 'ready' || !empty) c.input += '\n';
      return;
    }
    if (key === 'Enter') {
      submitChat(c.input.trim());
      return;
    }
    if (key === 'Backspace') {
      c.input = c.input.slice(0, -1);
      c.paletteSel = 0;
      c.paletteDismissed = false;
      return;
    }
    if (key.length === 1 && !ctrl && !alt) {
      if (c.block.kind !== 'ready' && empty && key !== '/') return;
      c.input += key;
      c.paletteSel = 0;
      c.paletteDismissed = false;
    }
  }

  function handleApprovalsKey(key) {
    const a = app.state.approvals;
    const items = pendingList();
    if (items.length === 0) { a.selected = 0; return; }
    a.selected = Math.min(Math.max(0, a.selected), items.length - 1);
    if (key === 'ArrowUp' || key === 'k') a.selected = Math.max(0, a.selected - 1);
    else if (key === 'ArrowDown' || key === 'j') a.selected = Math.min(items.length - 1, a.selected + 1);
    else if (['Enter', ' ', 'o'].includes(key)) openApprovalModal(items[a.selected]);
  }

  function handleJobsKey(key) {
    const jv = app.state.jobs;
    const snap = jv.snap;
    if (key === 'r') { jv.notice = 'Refreshed the scheduler state from state.db.'; return; }
    if (key === 'ArrowRight' || key === 'l' || key === 's') { jv.section = (jv.section + 1) % 3; return; }
    if (key === 'ArrowLeft' || key === 'h') { jv.section = (jv.section + 2) % 3; return; }
    const lens = [snap.jobs.length, snap.blocked.length, snap.recovery.length];
    if (key === 'ArrowUp' || key === 'k') {
      jv.sel[jv.section] = Math.max(0, jv.sel[jv.section] - 1);
      return;
    }
    if (key === 'ArrowDown' || key === 'j') {
      jv.sel[jv.section] = Math.min(Math.max(0, lens[jv.section] - 1), jv.sel[jv.section] + 1);
      return;
    }
    if (jv.section === 0 && snap.jobs.length > 0) {
      const job = snap.jobs[jv.sel[0]];
      if (key === 'p') {
        job.enabled = !job.enabled;
        jv.notice = (job.enabled ? 'Resumed ' : 'Paused ') + job.name + '.';
      } else if (key === 'x' || key === 'Enter') {
        app.state.modals.push({
          type: 'confirm',
          title: 'Run job now?',
          confirmLabel: 'Run job now',
          lines: [
            'Queues an immediate run of ' + job.name + '. The schedule stays as it is.',
            '',
            'Schedule  ' + job.schedule,
            'Prompt    ' + job.prompt,
          ],
          onConfirm() {
            snap.queueDepth++;
            jv.notice = `Queued ${job.name} (run run-${Math.random().toString(16).slice(2, 10)}).`;
            logEvent('Queued immediate run for ' + job.name);
          },
        });
      }
    } else if (jv.section === 1 && snap.blocked.length > 0) {
      if (['Enter', ' ', 'o'].includes(key)) {
        openApprovalModal(DATA.pendingForBlocked(snap.blocked[jv.sel[1]]));
      }
    } else if (jv.section === 2 && snap.recovery.length > 0) {
      const op = snap.recovery[jv.sel[2]];
      if (key === 'i' || key === 'Enter') {
        openInspect(op);
      } else if (key === 'R') {
        openApprovalModal(DATA.makeRecoveryApproval());
      }
    }
  }

  function handleConfigKey(key, ctrl) {
    const cv = app.state.configView;
    if (cv.conn.open) {
      handleConnKey(key, ctrl);
      return;
    }
    const pk = cv.picker;
    if (pk && pk.open) {
      const n = DATA.SECURITY_PROFILES.length;
      if (key === 'ArrowUp' || key === 'k') pk.selected = Math.max(0, pk.selected - 1);
      else if (key === 'ArrowDown' || key === 'j') pk.selected = Math.min(n - 1, pk.selected + 1);
      else if (key === 'Enter') {
        pk.open = false;
        openConfirmProfile(DATA.SECURITY_PROFILES[pk.selected]);
      } else if (key === 'Escape' || key === 'q' || key === 'p') pk.open = false;
      return;
    }
    const half = Math.max(1, Math.floor(app.rows / 3));
    const k = key.toLowerCase();
    if (key === 'r' && !ctrl) {
      cv.notice = 'Reloaded the config and ran doctor again.';
      cv.verifiedSecrets = false;
      cv.doctorState = 'loading';
      setTimeout(() => {
        cv.doctorState = 'ready';
        render();
      }, 700);
    } else if (key === 'v') {
      cv.notice = 'Checked the exec:// and keychain:// secret helpers (0 problems).';
      cv.verifiedSecrets = true;
    } else if (key === 'p') {
      openProfilePicker(true);
    } else if (key === 'd') {
      cv.showPassing = !cv.showPassing;
    } else if (key === 'ArrowUp' || key === 'k') cv.scroll = Math.max(0, cv.scroll - 1);
    else if (key === 'ArrowDown' || key === 'j') cv.scroll += 1;
    else if ((ctrl && k === 'u') || key === 'PageUp') cv.scroll = Math.max(0, cv.scroll - half);
    else if ((ctrl && k === 'd') || key === 'PageDown') cv.scroll += half;
    else if (key === 'g' || key === 'Home') cv.scroll = 0;
    else if (key === 'G' || key === 'End') cv.scroll = cv.maxScroll || 0;
  }

  function connProvider(p) {
    return DATA.providerByID(p.draft.providerID) || DATA.PROVIDERS[1];
  }

  function handleConnKey(key, ctrl) {
    const p = app.state.configView.conn;
    const prov = connProvider(p);

    if (key === 'Escape') {
      if (p.listOpen) { p.listOpen = false; p.filter = ''; }
      else if (p.editingBaseURL) { p.editingBaseURL = false; }
      else if (p.mode === 'key') { p.mode = 'edit'; p.focus = 'key'; }
      else if (p.mode === 'providers' && p.draft.providerID) { p.mode = 'edit'; }
      else { p.open = false; }
      return;
    }
    if (p.loading || p.saving) return;

    if (p.mode === 'providers') {
      if (key === 'ArrowUp' || key === 'k') p.provSel = Math.max(0, p.provSel - 1);
      else if (key === 'ArrowDown' || key === 'j') p.provSel = Math.min(DATA.PROVIDERS.length - 1, p.provSel + 1);
      else if (key === 'Enter') {
        const chosen = DATA.PROVIDERS[p.provSel];
        if (chosen.id !== p.draft.providerID) {
          p.draft.providerID = chosen.id;
          p.draft.baseURL = chosen.defaultBaseURL;
          p.draft.envVar = chosen.envVar;
          p.draft.primary = '';
          p.draft.fast = '';
          p.draft.pastedLen = 0;
          p.draft.filePath = '';
          p.draft.keyMode = chosen.keyless ? 'none' : p.envKeys[chosen.id] ? 'env' : 'paste';
        }
        p.problems = [];
        p.saveResult = null;
        p.mode = 'edit';
        p.focus = chosen.keyless || p.draft.keyMode === 'env' ? 'primary' : 'key';
        if (!chosen.keyless && p.draft.keyMode !== 'env') {
          p.mode = 'key';
          p.keySel = 0;
        }
      }
      return;
    }

    if (p.mode === 'repair') {
      if (key === 'ArrowLeft' || key === 'h') p.repairSel = 0;
      else if (key === 'ArrowRight' || key === 'l') p.repairSel = 1;
      else if (key === 'Enter') {
        if (p.repairSel === 0) {
          p.mode = 'providers';
          p.provSel = 0;
          p.draft = { providerID: '', baseURL: '', primary: '', fast: '', keyMode: 'none', envVar: '', filePath: '', pastedLen: 0 };
        } else p.note = `Edit ${app.state.config.path}, then press r on the Config tab.`;
      }
      return;
    }

    if (p.mode === 'key') {
      const modes = ['paste', 'env', 'file'];
      if (key === 'ArrowUp') { p.keySel = Math.max(0, p.keySel - 1); p.draft.keyMode = modes[p.keySel]; }
      else if (key === 'ArrowDown') { p.keySel = Math.min(2, p.keySel + 1); p.draft.keyMode = modes[p.keySel]; }
      else if (key === 'Enter') {
        if (!String(p.draft.primary || '').trim()) {
          p.mode = 'edit';
          p.focus = 'primary';
          p.errNote = '';
        } else {
          p.mode = 'edit';
          p.focus = 'save';
          saveConnection(p);
        }
      } else if (key === 'Backspace') {
        if (p.draft.keyMode === 'paste') p.draft.pastedLen = Math.max(0, p.draft.pastedLen - 1);
        else if (p.draft.keyMode === 'env') p.draft.envVar = p.draft.envVar.slice(0, -1);
        else if (p.draft.keyMode === 'file') p.draft.filePath = p.draft.filePath.slice(0, -1);
        p.saveResult = null;
      } else if (key.length === 1 && !ctrl) {
        if (p.draft.keyMode === 'paste') p.draft.pastedLen = Math.min(64, p.draft.pastedLen + 1);
        else if (p.draft.keyMode === 'env') p.draft.envVar += key;
        else if (p.draft.keyMode === 'file') p.draft.filePath += key;
        p.saveResult = null;
      }
      return;
    }

    // mode === 'edit'
    if (p.listOpen) {
      const { entries } = RENDER.connFiltered(p);
      if (key === 'ArrowUp') p.listIdx = Math.max(0, p.listIdx - 1);
      else if (key === 'ArrowDown') p.listIdx = Math.min(Math.max(0, entries.length - 1), p.listIdx + 1);
      else if (key === 'Backspace') { p.filter = p.filter.slice(0, -1); p.listIdx = 0; }
      else if (key === 'Enter') {
        const chosen = entries[p.listIdx] || { model: p.filter.trim() };
        if (p.listRow === 'primary') {
          if (!chosen.model) return;
          p.draft.primary = chosen.model;
        } else p.draft.fast = chosen.model;
        p.listOpen = false;
        p.filter = '';
      } else if (key.length === 1 && !ctrl) {
        p.filter += key;
        p.listIdx = 0;
      }
      return;
    }

    if (p.editingBaseURL) {
      if (key === 'Enter') { p.draft.baseURL = p.editBuf.trim(); p.editingBaseURL = false; }
      else if (key === 'Backspace') p.editBuf = p.editBuf.slice(0, -1);
      else if (key.length === 1 && !ctrl) p.editBuf += key;
      return;
    }

    const rows = RENDER.connFocusables(p);
    let idx = rows.indexOf(RENDER.connNormFocus(p));
    if (idx < 0) idx = 0;
    if (key === 'ArrowUp' || key === 'k') p.focus = rows[Math.max(0, idx - 1)];
    else if (key === 'ArrowDown' || key === 'j') p.focus = rows[Math.min(rows.length - 1, idx + 1)];
    else if (key === 'Enter') activateConnRow(p, rows[idx]);
  }

  // Simulated save outcomes mirror connection_save.go result rows.
  function finishSave(p) {
    const prov = connProvider(p);
    const outcome = p.simOutcome || 'ok';
    p.saving = false;
    if (outcome === 'rejected') {
      p.saveResult = { tone: 'danger', text: `${prov.label} rejected the key (401 invalid x-api-key). Not saved.`, action: 'Paste again' };
      app.state.status.conn = 'Rejected';
    } else if (outcome === 'conflict') {
      p.saveResult = { tone: 'danger', text: 'config.yaml changed on disk since this page loaded. Not saved.', action: 'Reload' };
    } else if (outcome === 'error') {
      p.saveResult = { tone: 'danger', text: "Couldn't save config.yaml: permission denied.", note: 'Backup: ~/.cvkeharness/config.yaml.bak-20261209T101500' };
    } else {
      p.orig = Object.assign({}, p.draft);
      const st = app.state;
      st.config.loaded = true;
      st.config.err = '';
      st.config.primary = `${p.draft.providerID} / ${p.draft.primary}`;
      st.config.fast = p.draft.fast ? `${p.draft.providerID} / ${p.draft.fast}` : 'Fast uses Primary';
      st.status.model = p.draft.primary || st.status.model;
      st.chat.block = { kind: 'ready', cause: '' };
      st.chat.hold = false;
      st.chat.holdNote = false;
      if (outcome === 'unreachable') {
        p.saveResult = { tone: 'warn', text: "Saved, not checked. Couldn't reach api.anthropic.com (dial tcp: i/o timeout).", action: 'Check again' };
        st.status.conn = 'Unreachable';
      } else if (outcome === 'unchecked') {
        p.saveResult = { tone: 'warn', text: 'Saved, not checked (no models endpoint).', goChat: true, warn: 'The pasted key is still in ~/.cvkeharness/keys; delete it if you no longer need it.' };
        st.status.conn = 'SavedNotChecked';
      } else {
        p.saveResult = { tone: 'ok', text: 'Saved. Chat is ready.', goChat: true, note: "Rewrites config.yaml; comments aren't kept. Backup: ~/.cvkeharness/config.yaml.bak-20261209T101500" };
        st.status.conn = 'Working';
      }
      logEvent('Saved connection: ' + st.config.primary);
    }
    if (p.saveResult && p.saveResult.action) p.focus = 'action';
    render();
  }

  function saveConnection(p) {
    p.saving = true;
    p.saveResult = null;
    p.listOpen = false;
    app.state.status.conn = 'Checking';
    app.state.chat.hold = true;
    setTimeout(() => finishSave(p), 1100);
  }

  function activateConnRow(p, row) {
    if (row === 'provider') {
      p.mode = 'providers';
      p.provSel = Math.max(0, DATA.PROVIDERS.findIndex((x) => x.id === p.draft.providerID));
    } else if (row === 'key') {
      p.mode = 'key';
      p.keySel = p.draft.keyMode === 'env' ? 1 : p.draft.keyMode === 'file' ? 2 : 0;
      if (p.draft.keyMode === 'none') p.draft.keyMode = 'paste';
    } else if (row === 'baseURL') {
      p.editingBaseURL = true;
      p.editBuf = p.draft.baseURL || '';
    } else if (row === 'primary' || row === 'fast') {
      p.listOpen = true;
      p.listRow = row;
      p.filter = '';
      p.listIdx = 0;
    } else if (row === 'discard') {
      p.draft = Object.assign({}, p.orig);
      p.saveResult = null;
      p.focus = 'primary';
    } else if (row === 'action' && p.saveResult) {
      const action = p.saveResult.action;
      if (action === 'Paste again') {
        p.saveResult = null;
        p.mode = 'key';
        p.keySel = 0;
        p.draft.keyMode = 'paste';
        p.draft.pastedLen = 0;
      } else if (action === 'Check again') {
        p.simOutcome = 'ok';
        saveConnection(p);
      } else if (action === 'Reload') {
        p.draft = Object.assign({}, p.orig);
        p.saveResult = null;
        p.focus = 'primary';
      }
    } else if (row === 'save') {
      if (!String(p.draft.primary || '').trim()) {
        p.errNote = 'Choose a Primary model first.';
        p.focus = 'primary';
        return;
      }
      p.errNote = '';
      saveConnection(p);
    }
  }

  // ---------- Mouse Click & Scroll Interaction inside Terminal ----------

  elScreen.addEventListener('click', (e) => {
    app.termFocused = true;
    const target = e.target.closest('[data-act]');
    if (!target) {
      render();
      return;
    }
    const act = target.getAttribute('data-act');
    if (act.startsWith('tab:')) {
      app.state.modals = [];
      switchView(act.slice(4));
    } else if (act === 'help-close' || act === 'inspect-back') {
      app.state.inline = null;
    } else if (act.startsWith('palette:')) {
      const matches = RENDER.slashMatches(app.state.chat.input);
      const m = matches[Number(act.slice(8))];
      if (m) submitChat(m.cmd);
    } else if (act.startsWith('picker:')) {
      const idx = Number(act.slice(7));
      const pk = app.state.configView.picker;
      if (pk) {
        pk.selected = idx;
        pk.open = false;
      }
      if (DATA.SECURITY_PROFILES[idx]) openConfirmProfile(DATA.SECURITY_PROFILES[idx]);
    } else if (act === 'doctor-toggle') {
      app.state.configView.showPassing = !app.state.configView.showPassing;
    } else if (act === 'open-conn') {
      app.state.modals = [];
      openConnectionPage();
      return;
    } else if (act === 'open-help') {
      openHelp();
    } else if (act === 'chat-edit-note') {
      app.state.chat.editNote = true;
    } else if (act === 'chat-bottom') {
      app.state.chat.follow = true;
      app.state.chat.hasNewOutput = false;
    } else if (act.startsWith('tool:')) {
      const idx = Number(act.slice(5));
      const tools = app.state.chat.items.filter((x) => x.kind === 'tool');
      if (tools[idx]) {
        app.state.chat.selectedTool = idx;
        tools[idx].tool.expanded = !tools[idx].tool.expanded;
      }
    } else if (act.startsWith('open-approval-idx:')) {
      const idx = Number(act.slice(18));
      const items = pendingList();
      if (items[idx]) {
        app.state.approvals.selected = idx;
        openApprovalModal(items[idx]);
        return;
      }
    } else if (act.startsWith('open-approval:')) {
      const id = act.slice(14);
      const found = pendingList().find((x) => x.id === id);
      if (found) { openApprovalModal(found); return; }
    } else if (act.startsWith('jobs-sec:')) {
      app.state.jobs.section = Number(act.slice(9));
    } else if (act.startsWith('jobs-row:')) {
      const [, secStr, rowStr] = act.split(':');
      const sec = Number(secStr);
      const row = Number(rowStr);
      const already = app.state.jobs.section === sec && app.state.jobs.sel[sec] === row;
      app.state.jobs.section = sec;
      app.state.jobs.sel[sec] = row;
      if (sec === 1 && app.state.jobs.snap.blocked[row]) {
        openApprovalModal(DATA.pendingForBlocked(app.state.jobs.snap.blocked[row]));
        return;
      }
      if (sec === 2 && already && app.state.jobs.snap.recovery[row]) openInspect(app.state.jobs.snap.recovery[row]);
    } else if (act === 'open-profile-picker') {
      openProfilePicker(true);
      return;
    } else if (act === 'conn-back') {
      app.state.configView.conn.open = false;
    } else if (act.startsWith('conn-prov:')) {
      app.state.configView.conn.provSel = Number(act.slice(10));
    } else if (act === 'conn-prov-continue') {
      handleConnKey('Enter', false);
    } else if (act.startsWith('conn-row:')) {
      const r = act.slice(9);
      if (r) {
        app.state.configView.conn.focus = r;
        activateConnRow(app.state.configView.conn, r);
      }
    } else if (act.startsWith('conn-pick-model:')) {
      app.state.configView.conn.listIdx = Number(act.slice(16));
      handleConnKey('Enter', false);
    } else if (act.startsWith('conn-keyopt:')) {
      const idx = Number(act.slice(12));
      app.state.configView.conn.keySel = idx;
      app.state.configView.conn.draft.keyMode = ['paste', 'env', 'file'][idx];
    } else if (act === 'conn-key-save') {
      handleConnKey('Enter', false);
    } else if (act === 'conn-action') {
      app.state.configView.conn.focus = 'action';
      activateConnRow(app.state.configView.conn, 'action');
    } else if (act === 'conn-save') {
      activateConnRow(app.state.configView.conn, 'save');
    } else if (act === 'conn-discard') {
      activateConnRow(app.state.configView.conn, 'discard');
    } else if (act.startsWith('conn-repair:')) {
      app.state.configView.conn.repairSel = Number(act.slice(12));
      handleConnKey('Enter', false);
    } else if (act === 'modal-toggle-effects' && app.state.modals.length) {
      const m = app.state.modals[app.state.modals.length - 1];
      m.effectsExpanded = !m.effectsExpanded;
    } else if (act === 'modal-toggle-taint' && app.state.modals.length) {
      const m = app.state.modals[app.state.modals.length - 1];
      m.taintExpanded = !m.taintExpanded;
    } else if (act === 'modal-scroll-end' && app.state.modals.length) {
      const m = app.state.modals[app.state.modals.length - 1];
      m.scrollToEnd = true;
    } else if (act === 'modal-scroll-unseen' && app.state.modals.length) {
      const m = app.state.modals[app.state.modals.length - 1];
      const first = Array.isArray(m.seenLines) ? m.seenLines.indexOf(false) : -1;
      if (first >= 0) {
        m.scrollToEnd = false;
        m.scroll = Math.min(first, m.maxScroll || 0);
      }
    } else if (act === 'modal-approve' && app.state.modals.length) {
      const m = app.state.modals[app.state.modals.length - 1];
      const card = m.type === 'approval' ? m.pending.request.card : null;
      if (card && !RENDER.approvalExpired(m.pending) && !m.pending.blockedReason && !m.tooSmall) {
        if (card.tier !== 2 || (card.salientTarget && m.seenAll && m.input === card.salientTarget)) {
          resolveApprovalModal(m, 'approved');
          return;
        }
      }
    } else if (act === 'modal-reject' && app.state.modals.length) {
      const m = app.state.modals[app.state.modals.length - 1];
      if (m.type === 'approval') { resolveApprovalModal(m, 'rejected'); return; }
    } else if (act === 'modal-cancel' && app.state.modals.length) {
      const m = app.state.modals[app.state.modals.length - 1];
      if (m.type === 'approval') { resolveApprovalModal(m, 'cancelled'); return; }
      app.state.modals.pop();
    } else if (act === 'modal-confirm-yes' && app.state.modals.length) {
      const top = app.state.modals[app.state.modals.length - 1];
      if (top.type === 'confirm' && !top.clipped) {
        app.state.modals.pop();
        if (top.onConfirm) top.onConfirm();
      }
    }
    render();
  });

  elScreen.addEventListener('wheel', (e) => {
    e.preventDefault();
    const delta = e.deltaY > 0 ? 2 : -2;
    const s = app.state;
    if (s.modals.length > 0) {
      const m = s.modals[s.modals.length - 1];
      m.scroll = Math.min(Math.max(0, (m.scroll || 0) + delta), m.maxScroll || 0);
      m.scrollToEnd = false;
    } else if (s.inline) {
      s.inline.scroll = Math.min(Math.max(0, (s.inline.scroll || 0) + delta), s.inline.maxScroll || 0);
    } else if (s.activeView === 'chat') {
      scrollChat(delta);
    } else if (s.activeView === 'config' && !s.configView.conn.open) {
      s.configView.scroll = Math.max(0, s.configView.scroll + delta);
    }
    render();
  }, { passive: false });

  document.addEventListener('mousedown', (e) => {
    const insideTerm = elTermWin.contains(e.target);
    if (app.termFocused !== insideTerm) {
      app.termFocused = insideTerm;
      render();
    }
  });

  document.addEventListener('keydown', handleKeyDown);

  document.addEventListener('paste', (e) => {
    if (!app.termFocused) return;
    const s = app.state;
    if (s.modals.length > 0) {
      const top = s.modals[s.modals.length - 1];
      if (top.type === 'approval' && top.pending.request.card.tier === 2) {
        e.preventDefault();
        top.pasteRefused = true;
        logEvent('Refused paste in Tier 2 modal (matches Go security invariant)');
        render();
      }
      return;
    }
    if (s.activeView === 'chat' && !s.inline && !s.chat.running && !s.chat.transcriptFocus && s.chat.block.kind === 'ready') {
      const txt = (e.clipboardData || window.clipboardData).getData('text');
      if (txt) {
        e.preventDefault();
        s.chat.input += txt;
        render();
      }
    }
  });

  // ---------- Preview State Presets (sidebar) ----------

  function mkTool(name, summary, status, detail, extra) {
    return {
      kind: 'tool',
      tool: Object.assign({
        callID: 'tc-pv-' + status,
        name,
        summary,
        confinement: 'confined',
        decision: 'allow',
        unapproved: '',
        status,
        detail: detail || '',
        bytes: 0,
        lines: 0,
        truncated: false,
        running: false,
        expanded: false,
        taint: '',
      }, extra || {}),
    };
  }

  function openConnPreview(mode, extra) {
    const s = app.state;
    s.modals = [];
    s.activeView = 'config';
    const conn = DATA.defaultConnectionPage(Object.assign({ open: true, mode }, extra || {}));
    conn.simOutcome = app.saveOutcome;
    s.configView.conn = conn;
    return conn;
  }

  const PREVIEWS = {
    chat: {
      tool_outcomes() {
        const c = app.state.chat;
        app.state.activeView = 'chat';
        c.block = { kind: 'ready', cause: '' };
        c.items = [
          { kind: 'user', text: 'Rotate the nginx logs and restart the worker pool.' },
          mkTool('shell', 'du -sh /var/log/nginx', 'ok', '', { lines: 4, bytes: 120 }),
          mkTool('service_manage', 'systemctl restart nginx', 'deferred'),
          mkTool('shell', 'logrotate -f /etc/logrotate.d/nginx', 'cancelled'),
          mkTool('file_write', '/etc/nginx/conf.d/workers.conf', 'skipped', 'an earlier call in this batch was rejected'),
          mkTool('shell', 'nginx -s reload', 'crashed'),
          mkTool('shell', 'rm -rf /var/log/nginx', 'denied', 'filesystem.delete denied by reasonable policy'),
          mkTool('service_manage', 'systemctl stop nginx', 'rejected', 'operator rejected'),
          mkTool('web_fetch', 'https://status.example.com', 'refused', 'egress not allowed by policy'),
          mkTool('shell', 'nginx -t', 'failed', 'exit status 1', { lines: 2, bytes: 96 }),
          { kind: 'notice', text: 'Turn cancelled.' },
        ];
        c.selectedTool = 0;
        c.follow = true;
      },
      cancelling() {
        app.state.activeView = 'chat';
        app.state.chat.block = { kind: 'ready', cause: '' };
        startSimulatedTurn('Check nginx worker status and memory usage');
        const id = setTimeout(() => cancelTurn(), 800);
        app.streamTimers.push(id);
      },
      hold() {
        const c = app.state.chat;
        app.state.activeView = 'chat';
        c.block = { kind: 'ready', cause: '' };
        c.hold = true;
        c.holdNote = true;
        c.input = 'restart nginx on web-01';
      },
      new_output() {
        app.state.activeView = 'chat';
        app.state.chat.block = { kind: 'ready', cause: '' };
        app.state.chat.follow = false;
        app.state.chat.scrollOffset = 0;
        app.state.chat.hasNewOutput = true;
      },
    },
    approval: {
      confirm_clipped() {
        app.state.config.overrides = [
          'filesystem.delete: ask',
          'network.egress: allow',
          'package.manage: allow',
          'service.changes: allow',
          'shell.unknown_commands: ask',
          'credentials.read: ask',
        ];
        app.state.modals = [];
        const next = DATA.SECURITY_PROFILES.find((p) => p.id !== app.state.status.profile);
        openConfirmProfile(next);
      },
    },
    conn: {
      providers_problem() {
        openConnPreview('providers', {
          problems: ['connections.anthropic.api_key: env://ANTHROPIC_KEY is not a supported reference (use env://NAME, file://PATH, exec://… or keychain://…)'],
        });
      },
      providers_unprobed() {
        openConnPreview('providers', { lmProbed: false, envKeys: { openai: false, anthropic: false, openrouter: false, lmstudio: false } });
      },
      edit_problem() {
        openConnPreview('edit', { problems: ['models.fast: connection "spare" is not defined in connections'], focus: 'fast' });
      },
      saving() {
        const p = openConnPreview('edit', { focus: 'save', saving: true });
        p.draft.primary = 'claude-sonnet-4-5';
      },
      saved_ok() {
        openConnPreview('edit', {
          focus: 'save',
          saveResult: { tone: 'ok', text: 'Saved. Chat is ready.', goChat: true, note: "Rewrites config.yaml; comments aren't kept. Backup: ~/.cvkeharness/config.yaml.bak-20261209T101500" },
        });
      },
      rejected() {
        const p = openConnPreview('edit', { focus: 'action', saveResult: { tone: 'danger', text: 'Anthropic API rejected the key (401 invalid x-api-key). Not saved.', action: 'Paste again' } });
        p.draft.keyMode = 'paste';
        p.draft.pastedLen = 40;
        p.orig = Object.assign({}, p.draft);
      },
      unreachable() {
        openConnPreview('edit', { focus: 'action', saveResult: { tone: 'warn', text: "Saved, not checked. Couldn't reach api.anthropic.com (dial tcp: i/o timeout).", action: 'Check again' } });
      },
      conflict() {
        openConnPreview('edit', { focus: 'action', saveResult: { tone: 'danger', text: 'config.yaml changed on disk since this page loaded. Not saved.', action: 'Reload' } });
      },
      save_error() {
        openConnPreview('edit', { focus: 'save', saveResult: { tone: 'danger', text: "Couldn't save config.yaml: open ~/.cvkeharness/config.yaml.tmp: permission denied.", note: 'Backup: ~/.cvkeharness/config.yaml.bak-20261209T101500' } });
      },
      models_loading() {
        openConnPreview('edit', { focus: 'primary', listOpen: true, listRow: 'primary', modelsSt: 'loading' });
      },
      models_failed() {
        openConnPreview('edit', { focus: 'primary', listOpen: true, listRow: 'primary', modelsSt: 'failed', modelsLine: "Couldn't load models (401 invalid x-api-key). Type a model ID." });
      },
      models_typeonly() {
        const legacy = { providerID: 'codex', baseURL: '', primary: 'gpt-5-codex', fast: '', keyMode: 'none', envVar: '', filePath: '', pastedLen: 0 };
        openConnPreview('edit', { focus: 'primary', listOpen: true, listRow: 'primary', modelsSt: 'typeonly', orig: legacy });
      },
      key_continue() {
        const empty = { providerID: 'openai', baseURL: '', primary: '', fast: '', keyMode: 'paste', envVar: 'OPENAI_API_KEY', filePath: '', pastedLen: 12 };
        openConnPreview('key', { keySel: 0, orig: Object.assign({}, empty, { providerID: '' }), draft: empty });
      },
      long_values() {
        const p = openConnPreview('edit', { focus: 'save' });
        p.draft.providerID = 'openai';
        p.draft.baseURL = 'https://llm-gateway.internal.example.corp/openai/deployments/prod-eastus2/v1';
        p.draft.envVar = 'OPENAI_API_KEY';
        p.draft.primary = 'azure/gpt-5-2025-08-07-enterprise-deployment-eastus2-with-a-very-long-identifier';
        p.draft.fast = 'azure/gpt-4.1-mini-2025-04-14-enterprise-deployment';
        app.state.status.sandbox = { available: false, mechanism: '' };
        app.state.config.sandboxInteractive = 'required';
      },
    },
    jobs: {
      loading() { const sn = app.state.jobs.snap; sn.loaded = false; sn.backendMissing = false; sn.schedulerErr = ''; },
      no_backend() { const sn = app.state.jobs.snap; sn.loaded = false; sn.backendMissing = true; sn.schedulerErr = ''; },
      unavailable() { app.state.jobs.snap.schedulerErr = 'open ~/.cvkeharness/state.db: database is locked'; },
      load_error() { app.state.jobs.snap.loadErr = 'list runs: context deadline exceeded'; },
      recovery_off() { app.state.jobs.snap.recoveryConfigured = false; },
      breaker_open() {
        const j = app.state.jobs.snap.jobs[0];
        j.breaker = { llmRuns: 3, runsPerHour: 3, tokens: 51200, tokensPerHour: 50000, openUntil: '13:00 UTC' };
        j.probeUnreadable = true;
        app.state.jobs.section = 0;
        app.state.jobs.sel[0] = 0;
      },
      many() {
        const sn = app.state.jobs.snap;
        const now = Date.now();
        for (let i = 0; i < 6; i++) {
          sn.blocked.push({
            approval: DATA.makeJobApproval('apr-job-extra-' + i, i % 2 ? 2 : 1, i === 2 ? -1 : 20 + i),
            jobName: 'fleet-check-' + (i + 1),
            createdAt: now - (i + 1) * 37 * 60 * 1000,
            policyChanged: i === 4,
            policyReason: '',
          });
        }
        for (let i = 0; i < 8; i++) {
          sn.recovery.push(Object.assign(JSON.parse(JSON.stringify(sn.recovery[i % 2])), { id: 'op-77' + i + '1234567', updatedAgo: (i + 4) + 'h ago' }));
        }
        app.state.jobs.section = 1;
      },
    },
    config: {
      config_error() {
        app.state.config.err = "line 7: models.primary.connection: unknown connection \"anthropc\"";
      },
      doctor_loading() { app.state.configView.doctorState = 'loading'; },
      doctor_never() { app.state.configView.doctorState = 'never'; },
      memory_long() {
        app.state.config.memoryOn = true;
        app.state.config.memoryTarget = 'payments-db-primary-eu-west-1.internal.example.corp (production, enrolled 2026-11-30 by ops-oncall)';
      },
    },
  };

  function applyPreview(group, value) {
    if (!value) return;
    const s = app.state;
    if (group === 'approval' && value !== 'confirm_clipped') {
      s.modals = [];
      s.inline = null;
      openApprovalModal(DATA.makeEdgeApproval(value));
      logEvent('Preview: Effect Card · ' + value);
      return;
    }
    const fn = PREVIEWS[group] && PREVIEWS[group][value];
    if (!fn) return;
    s.inline = null;
    if (group === 'jobs') { s.modals = []; s.activeView = 'jobs'; }
    if (group === 'config') { s.modals = []; s.activeView = 'config'; s.configView.conn.open = false; }
    if (group === 'chat') s.modals = [];
    fn();
    logEvent('Preview: ' + group + ' · ' + value);
    render();
  }

  // ---------- Workbench Controls Setup ----------

  function initWorkbench() {
    // Build scenario chips
    DATA.SCENARIOS.forEach((sc) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'scenario-chip' + (sc.id === app.activeScenario ? ' active' : '');
      btn.setAttribute('data-scenario', sc.id);
      btn.textContent = sc.label;
      btn.addEventListener('click', () => {
        app.termFocused = true;
        loadScenario(sc.id);
      });
      elScenarios.appendChild(btn);
    });

    // Size buttons
    document.querySelectorAll('[data-size]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const [c, r] = btn.getAttribute('data-size').split('x').map(Number);
        app.cols = c;
        app.rows = r;
        applyGeometry();
        render();
      });
    });

    // Theme buttons
    document.querySelectorAll('[data-theme-btn]').forEach((btn) => {
      btn.addEventListener('click', () => {
        app.theme = btn.getAttribute('data-theme-btn');
        applyGeometry();
        render();
      });
    });

    // Grid toggle
    const btnGrid = document.getElementById('btn-grid');
    btnGrid.addEventListener('click', () => {
      app.grid = !app.grid;
      btnGrid.classList.toggle('active', app.grid);
      applyGeometry();
    });

    // Sidebar toggle
    const btnInspector = document.getElementById('btn-inspector');
    btnInspector.addEventListener('click', () => {
      const collapsed = elSidebar.classList.toggle('collapsed');
      btnInspector.classList.toggle('active', !collapsed);
    });

    // Custom dimensions
    document.getElementById('sb-cols').addEventListener('change', (e) => {
      app.cols = Math.min(180, Math.max(40, Number(e.target.value) || 100));
      applyGeometry();
      render();
    });
    document.getElementById('sb-rows').addEventListener('change', (e) => {
      app.rows = Math.min(60, Math.max(14, Number(e.target.value) || 30));
      applyGeometry();
      render();
    });
    document.getElementById('sb-fontsize').addEventListener('input', (e) => {
      app.fontSize = Number(e.target.value) || 13;
      applyGeometry();
    });

    // Live State Mutators
    document.getElementById('sb-target').addEventListener('change', (e) => {
      const v = e.target.value;
      if (v === 'prod') app.state.status.target = { host: 'prod-db-01', environment: 'prod', verified: true };
      else if (v === 'staging') app.state.status.target = { host: 'web-01', environment: 'staging', verified: true };
      else app.state.status.target = { host: 'Glebs-MacBook-Pro', environment: '', verified: false };
      render();
    });

    document.getElementById('sb-sandbox').addEventListener('change', (e) => {
      const v = e.target.value;
      if (v === 'unconfined') app.state.status.sandbox = { available: false, mechanism: '' };
      else app.state.status.sandbox = { available: true, mechanism: v };
      render();
    });

    document.getElementById('sb-taint').addEventListener('change', (e) => {
      const v = e.target.value;
      if (v === 'clean') app.state.status.taint = [];
      else if (v === 'one') app.state.status.taint = [{ label: 'web_fetch:release-notes.example.org' }];
      else {
        app.state.status.taint = [
          { label: 'web_fetch:status.example.com' },
          { label: 'log_inspect:/var/log/nginx/error.log' },
          { label: 'file_read:/tmp/ticket-412.txt' },
          { label: 'web_fetch:docs.example.org/changelog' },
          { label: 'log_inspect:/var/log/auth.log' },
        ];
      }
      render();
    });

    document.getElementById('sb-profile').addEventListener('change', (e) => {
      const v = e.target.value;
      if (v === 'blocked') {
        app.state.status.blocked = true;
        app.state.status.conn = 'Broken';
        app.state.chat.block = { kind: 'broken', cause: 'the session is blocked because the security policy changed while a turn was running. Restart the session to continue.' };
      } else {
        if (app.state.status.blocked) {
          app.state.status.conn = 'Working';
          app.state.chat.block = { kind: 'ready', cause: '' };
        }
        app.state.status.blocked = false;
        app.state.status.profile = v;
        const found = DATA.SECURITY_PROFILES.find((p) => p.id === v);
        if (found) app.state.status.policyHash = found.hash;
      }
      render();
    });

    document.getElementById('sb-conn').addEventListener('change', (e) => {
      const v = e.target.value;
      app.state.status.conn = v;
      if (v === 'NotSetUp') app.state.chat.block = { kind: 'not_connected', cause: '' };
      else if (v === 'Broken' || v === 'Rejected') app.state.chat.block = { kind: 'broken', cause: 'Anthropic rejected the key (401 invalid x-api-key)' };
      else app.state.chat.block = { kind: 'ready', cause: '' };
      render();
    });

    document.getElementById('sb-daemon').addEventListener('change', (e) => {
      const on = e.target.value === 'running';
      app.state.jobs.snap.daemonRunning = on;
      app.state.jobs.snap.activeLeases = on ? 1 : 0;
      render();
    });

    // Trigger Event Buttons
    document.getElementById('act-stream').addEventListener('click', () => {
      app.state.modals = [];
      app.state.activeView = 'chat';
      app.state.chat.block = { kind: 'ready', cause: '' };
      app.termFocused = true;
      startSimulatedTurn('Check nginx worker status and memory usage');
    });
    document.getElementById('act-tier1').addEventListener('click', () => {
      app.termFocused = true;
      triggerApprovalModal(1);
    });
    document.getElementById('act-tier2').addEventListener('click', () => {
      app.termFocused = true;
      triggerApprovalModal(2);
    });
    document.getElementById('act-help').addEventListener('click', () => {
      app.termFocused = true;
      app.state.modals = [];
      openHelp();
      render();
    });
    document.getElementById('act-profile').addEventListener('click', () => {
      app.termFocused = true;
      app.state.modals = [];
      openProfilePicker(false);
    });
    document.querySelectorAll('[data-preview]').forEach((sel) => {
      sel.addEventListener('change', (e) => {
        app.termFocused = true;
        applyPreview(sel.getAttribute('data-preview'), e.target.value);
        e.target.value = '';
      });
    });
    document.getElementById('pv-save').addEventListener('change', (e) => {
      app.saveOutcome = e.target.value;
      app.state.configView.conn.simOutcome = app.saveOutcome;
      logEvent('Next connection save will simulate: ' + app.saveOutcome);
    });
    document.getElementById('act-close-modals').addEventListener('click', () => {
      app.state.modals = [];
      app.state.inline = null;
      render();
    });

    // Export Go Lip Gloss Theme Dialog
    const dialogBackdrop = document.getElementById('export-dialog');
    const exportCode = document.getElementById('export-code');
    document.getElementById('btn-export-go').addEventListener('click', () => {
      const readThemeVars = (themeName) => {
        const prev = document.documentElement.getAttribute('data-theme');
        document.documentElement.setAttribute('data-theme', themeName);
        const cs = getComputedStyle(document.documentElement);
        const out = {};
        THEME_TOKENS.forEach(([name, varName]) => {
          out[name] = cs.getPropertyValue(varName).trim();
        });
        document.documentElement.setAttribute('data-theme', prev);
        return out;
      };
      const L = readThemeVars('light');
      const D = readThemeVars('dark');
      const nameW = Math.max(...THEME_TOKENS.map(([n]) => n.length));
      const snippet = [
        '// Generated from tui-mockup/styles.css (My Design Language). Paste into internal/tui/styles.go (NewTheme).',
        '// NO_COLOR / TERM=dumb: lipgloss renders these as plain text via termenv.Ascii.',
        ...THEME_TOKENS.map(([n]) => `${n.padEnd(nameW)} := lipgloss.AdaptiveColor{Light: "${L[n]}", Dark: "${D[n]}"}`),
      ].join('\n');
      exportCode.textContent = snippet;
      dialogBackdrop.classList.add('open');
      app.termFocused = false;
    });

    document.getElementById('export-close').addEventListener('click', () => {
      dialogBackdrop.classList.remove('open');
      app.termFocused = true;
      render();
    });
    document.getElementById('export-copy').addEventListener('click', () => {
      navigator.clipboard && navigator.clipboard.writeText(exportCode.textContent);
      logEvent('Copied Go Lip Gloss palette to clipboard');
    });

    // Live 1s countdown tick for approval expiry timers
    setInterval(() => {
      if (app.state.activeView === 'approvals' || app.state.activeView === 'jobs' || app.state.modals.some((m) => m.type === 'approval')) {
        render();
      }
    }, 1000);
  }

  // Boot
  initWorkbench();
  applyGeometry();
  loadScenario('active_chat');

  // Test hook for headless frame checks (node); unused by the page itself.
  window.TUI_APP = { app, loadScenario, applyPreview, handleKeyDown, openHelp, openInspect, openProfilePicker, stopStream, PREVIEWS };
})();
