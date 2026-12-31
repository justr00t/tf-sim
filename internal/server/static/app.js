(function () {
  'use strict';

  const root = document.documentElement;
  const stageTabs = document.querySelectorAll('[data-set-view]');
  const stagePanels = document.querySelectorAll('section.stage-panel[role="tabpanel"]');
  const statePills = document.querySelectorAll('[data-set-state]');
  const filterBtns = document.querySelectorAll('[data-filter-provider]');

  let activePolicyFile = 'storage_encryption.rego';
  let activePolicyRelPath = 'testdata/policies/storage_encryption.rego';
  let activeCorpusDir = 'testdata/plans';
  let activeSchemaPath = 'testdata/schemas/multicloud_schema.json';
  let activeReposDir = 'testdata/repos';
  let activePatchKey = 'data-azure';
  let activeFilterProvider = 'all';
  let workspaceAllowWrite = false;
  let stageCApplyInFlight = false;
  let activeAvailablePolicies = [];
  let activeCustomUploaded = false;
  let activeWorkspaceEmpty = false;
  let activeDiagnostics = [];
  let schemaCacheByPath = {};
  let schemaFetchInFlight = {};
  let schemaCacheEpoch = 0;
  let policySources = {};
  let lastLoaderTrigger = null;

  const fallbackPatches = {
    'payments-aws': {
      title: 'Unified Git Diff · testdata/repos/payments-aws/main.tf',
      filePath: 'testdata/repos/payments-aws/main.tf',
      planPath: 'testdata/plans/repo_payments_aws.json',
      addr: 'aws_s3_bucket.unencrypted_reports',
      attr: '["server_side_encryption_configuration", "rule", "apply_server_side_encryption_by_default", "sse_algorithm"] = "aws:kms"',
      rawPatch: '',
      lines: [
        ['21', '# Monthly financial reports bucket (currently missing server-side encryption)', ''],
        ['22', 'resource "aws_s3_bucket" "unencrypted_reports" {', ''],
        ['23', '  # Retain bucket name for downstream billing export', ''],
        ['24', '  bucket = "company-unencrypted-reports"', ''],
        ['+25', '+ server_side_encryption_configuration {', 'line-add'],
        ['+26', '+   rule {', 'line-add'],
        ['+27', '+     apply_server_side_encryption_by_default {', 'line-add'],
        ['+28', '+       sse_algorithm = "aws:kms"', 'line-add'],
        ['+29', '+     }', 'line-add'],
        ['+30', '+   }', 'line-add'],
        ['+31', '+ }', 'line-add'],
        ['32', '}', '']
      ]
    },
    'data-azure': {
      title: 'Unified Git Diff · testdata/repos/data-azure/main.tf',
      filePath: 'testdata/repos/data-azure/main.tf',
      planPath: 'testdata/plans/repo_data_azure.json',
      addr: 'azurerm_storage_account.insecure_transfer',
      attr: '["https_traffic_only_enabled"] = true',
      rawPatch: '',
      lines: [
        ['14', '# Legacy data ingestion storage account (non-compliant HTTPS setting)', ''],
        ['15', 'resource "azurerm_storage_account" "insecure_transfer" {', ''],
        ['16', '  name                     = "insecuretransfer"', ''],
        ['17', '  resource_group_name      = "rg-data"', ''],
        ['22', '  # Legacy toggle - must be remediated to true', ''],
        ['-23', '- https_traffic_only_enabled = false', 'line-del'],
        ['+23', '+ https_traffic_only_enabled = true', 'line-add'],
        ['24', '}', '']
      ]
    },
    'ml-gcp': {
      title: 'Unified Git Diff · testdata/repos/ml-gcp/main.tf',
      filePath: 'testdata/repos/ml-gcp/main.tf',
      planPath: 'testdata/plans/repo_ml_gcp.json',
      addr: 'google_storage_bucket.open_training_data',
      attr: '["uniform_bucket_level_access"] = true',
      rawPatch: '',
      lines: [
        ['14', '# Raw training dataset bucket (non-compliant ACL access setting)', ''],
        ['15', 'resource "google_storage_bucket" "open_training_data" {', ''],
        ['16', '  name     = "ml-training-raw"', ''],
        ['19', '  # Must enforce uniform bucket-level IAM access', ''],
        ['-20', '- uniform_bucket_level_access = false', 'line-del'],
        ['+20', '+ uniform_bucket_level_access = true', 'line-add'],
        ['21', '}', '']
      ]
    }
  };

  let patchPlanPaths = {
    'payments-aws': fallbackPatches['payments-aws'].planPath,
    'data-azure': fallbackPatches['data-azure'].planPath,
    'ml-gcp': fallbackPatches['ml-gcp'].planPath
  };

  let livePatches = {
    'payments-aws': Object.assign({}, fallbackPatches['payments-aws']),
    'data-azure': Object.assign({}, fallbackPatches['data-azure']),
    'ml-gcp': Object.assign({}, fallbackPatches['ml-gcp'])
  };
  let liveSkipped = [];

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  const announceTimers = {};

  function announceStatus(message, politeness) {
    const text = String(message || '').trim();
    if (!text) return;
    const isAssertive = politeness === 'assertive';
    const targetId = isAssertive ? 'a11y-alert-announcer' : 'a11y-status-announcer';
    const target = document.getElementById(targetId);
    if (!target) return;
    if (announceTimers[targetId]) {
      clearTimeout(announceTimers[targetId]);
    }
    target.textContent = '';
    announceTimers[targetId] = setTimeout(function () {
      target.textContent = text;
      delete announceTimers[targetId];
    }, 30);
  }

  function addDescribedBy(el, id) {
    if (!el || !id) return;
    const existing = (el.getAttribute('aria-describedby') || '').trim();
    const tokens = existing ? existing.split(/\s+/) : [];
    if (tokens.indexOf(id) === -1) {
      tokens.push(id);
      el.setAttribute('aria-describedby', tokens.join(' '));
    }
  }

  function removeDescribedBy(el, id) {
    if (!el || !id) return;
    const existing = (el.getAttribute('aria-describedby') || '').trim();
    if (!existing) return;
    const tokens = existing.split(/\s+/).filter(function (t) { return t && t !== id; });
    if (tokens.length > 0) {
      el.setAttribute('aria-describedby', tokens.join(' '));
    } else {
      el.removeAttribute('aria-describedby');
    }
  }

  function setFieldError(inputs, statusEl, message) {
    const fieldList = (Array.isArray(inputs) ? inputs : [inputs]).filter(Boolean);
    const msg = String(message || '').trim();
    const statusId = statusEl && statusEl.id ? statusEl.id : '';
    fieldList.forEach(function (input) {
      input.setAttribute('aria-invalid', 'true');
      if (statusId) {
        addDescribedBy(input, statusId);
      }
    });
    if (statusEl) {
      statusEl.hidden = false;
      statusEl.classList.add('status-msg-error');
      statusEl.textContent = msg;
    }
    if (msg) {
      announceStatus(msg, 'assertive');
    }
  }

  function clearFieldError(inputs, statusEl, defaultText) {
    const fieldList = (Array.isArray(inputs) ? inputs : [inputs]).filter(Boolean);
    const statusId = statusEl && statusEl.id ? statusEl.id : '';
    fieldList.forEach(function (input) {
      input.removeAttribute('aria-invalid');
      if (statusId) {
        removeDescribedBy(input, statusId);
      }
    });
    if (statusEl) {
      statusEl.classList.remove('status-msg-error');
      if (defaultText !== undefined) {
        statusEl.textContent = defaultText;
      }
    }
  }

  async function requestJSON(url, options) {
    let res;
    try {
      res = await fetch(url, options);
    } catch (err) {
      const rawMsg = err && err.message ? String(err.message).trim() : '';
      const networkError = new Error(rawMsg || 'Network request failed. Check that the server is running and try again.');
      networkError.isNetworkError = true;
      networkError.status = 0;
      networkError.code = 'network_error';
      throw networkError;
    }

    let data = {};
    try {
      data = await res.json();
    } catch (_parseErr) {
      data = {};
    }

    if (!res.ok) {
      const serverMsg = (data && typeof data.error === 'string' && data.error.trim())
        ? data.error.trim()
        : ('Request failed (HTTP ' + res.status + ').');
      const code = (data && typeof data.code === 'string' && data.code.trim())
        ? data.code.trim()
        : '';
      const httpError = new Error(serverMsg);
      httpError.status = res.status;
      httpError.code = code;
      httpError.payload = data;
      throw httpError;
    }

    return data;
  }

  function formatRequestError(err) {
    const baseMsg = (err && err.message) ? String(err.message).trim() : 'Unexpected error occurred.';
    if (err && err.code && err.code !== 'network_error') {
      return baseMsg + ' [' + err.code + ']';
    }
    return baseMsg;
  }

  function ensureSentence(text) {
    const trimmed = String(text || '').trim();
    if (!trimmed) return '';
    return /[.!?]$/.test(trimmed) ? trimmed : (trimmed + '.');
  }

  function showFeedbackBanner(bannerEl, variant, heading, detail, actionConfig) {
    if (!bannerEl) return;
    const toneClass = variant === 'success'
      ? 'feedback-success'
      : (variant === 'info' ? 'feedback-info' : 'feedback-error');
    bannerEl.className = 'inline-feedback-banner ' + toneClass;
    bannerEl.hidden = false;

    let html = '<div><strong>' + escapeHtml(heading) + '</strong> ' + escapeHtml(detail) + '</div>';
    if (actionConfig && actionConfig.label) {
      const btnIdAttr = actionConfig.id ? (' id="' + escapeHtml(actionConfig.id) + '"') : '';
      html += '<div class="inline-feedback-actions"><button type="button" class="tactile-btn"' + btnIdAttr + '>' + escapeHtml(actionConfig.label) + '</button></div>';
    }
    bannerEl.innerHTML = html;

    if (actionConfig && typeof actionConfig.onClick === 'function') {
      const actionBtn = bannerEl.querySelector('.inline-feedback-actions button');
      if (actionBtn) {
        actionBtn.addEventListener('click', actionConfig.onClick);
      }
    }
  }

  function hideFeedbackBanner(bannerEl) {
    if (!bannerEl) return;
    bannerEl.hidden = true;
    bannerEl.innerHTML = '';
  }

  function updateStageCApplyControls() {
    const modeBadge = document.getElementById('stage-c-write-mode-badge');
    const modeHint = document.getElementById('stage-c-mode-hint');
    const selectedBtn = document.getElementById('btn-apply-patch');
    const allBtn = document.getElementById('btn-apply-all-patches');
    const hasPatches = Object.keys(livePatches).length > 0;
    const hasSelectedPatch = Boolean(activePatchKey && (activePatchKey in livePatches));
    const allowWrite = Boolean(workspaceAllowWrite);

    if (modeBadge) {
      if (allowWrite) {
        modeBadge.className = 'badge-stamp stamp-warn';
        modeBadge.textContent = 'DISK WRITE ENABLED (--allow-write)';
      } else {
        modeBadge.className = 'badge-stamp stamp-info';
        modeBadge.textContent = 'READ-ONLY SANDBOX (IN-MEMORY)';
      }
    }
    if (modeHint) {
      modeHint.textContent = allowWrite
        ? 'Disk write mode enabled (--allow-write): applying patches mutates .tf files on disk and re-verifies the corpus.'
        : 'In-memory sandbox mode: patches update backtest verification without modifying files on disk.';
    }
    if (selectedBtn) {
      selectedBtn.textContent = allowWrite
        ? 'Apply Selected Patch to Disk (--write)'
        : 'Simulate Selected Patch (In-Memory)';
      selectedBtn.disabled = stageCApplyInFlight || !hasSelectedPatch;
    }
    if (allBtn) {
      allBtn.textContent = allowWrite
        ? 'Apply All Patches to Disk (--write)'
        : 'Simulate All Patches (In-Memory)';
      allBtn.disabled = stageCApplyInFlight || !hasPatches;
    }
  }

  function getVerdictAnnouncement(ws) {
    if (ws) {
      const isEmpty = Boolean(ws.empty_workspace) || ws.state === 'empty';
      if (isEmpty) {
        return 'Workspace empty: 0 repositories loaded.';
      }
      const bt = ws.backtest || {};
      const totalRepos = bt.total_repos_analyzed || 0;
      const blockedRepos = bt.blocked_plans_count || 0;
      const totalViolations = bt.total_violations || 0;
      const diags = (ws.verification && ws.verification.diagnostics) ? ws.verification.diagnostics : [];
      if (ws.state === 'fail-open-caught' || diags.length > 0) {
        return 'Fail-open schema error caught: ' + diags.length + ' undefined attribute' + (diags.length === 1 ? '' : 's') + '.';
      }
      if (ws.state === 'enforce-ready' || blockedRepos === 0) {
        return 'Enforce-ready: 0 of ' + totalRepos + ' repositories blocked.';
      }
      return 'Blocked: ' + blockedRepos + ' of ' + totalRepos + ' repositories would fail CI/CD with ' + totalViolations + ' violation' + (totalViolations === 1 ? '' : 's') + '.';
    }
    const stampEl = document.getElementById('verdict-stamp');
    const titleEl = document.getElementById('verdict-title');
    const stampText = stampEl ? stampEl.textContent.trim() : '';
    const titleText = titleEl ? titleEl.textContent.replace(/\s+/g, ' ').trim() : '';
    return [stampText, titleText].filter(Boolean).join(' ');
  }

  function updateCliPreview(viewName) {
    const cliEl = document.getElementById('cli-cmd-preview');
    if (!cliEl) return;
    const polPath = activePolicyRelPath || ('testdata/policies/' + activePolicyFile);
    const schemaPath = activeSchemaPath || 'testdata/schemas/multicloud_schema.json';
    const corpusDir = activeCorpusDir || 'testdata/plans/';
    const reposDir = (activeReposDir || 'testdata/repos').replace(/\\/g, '/').replace(/\/+$/, '');
    if (viewName === 'verify') {
      cliEl.textContent = 'tf-sim verify --policy ' + polPath + ' --schema ' + schemaPath;
    } else if (viewName === 'remediate') {
      const activePatch = activePatchKey ? livePatches[activePatchKey] : null;
      const planPath =
        (activePatch && activePatch.planPath) ||
        (activePatchKey && patchPlanPaths[activePatchKey]) ||
        'plan.json';
      let tfDir = reposDir;
      if (activePatch && activePatch.filePath) {
        const normalizedFilePath = String(activePatch.filePath).replace(/\\/g, '/').replace(/\/+$/, '');
        const lastSlash = normalizedFilePath.lastIndexOf('/');
        if (lastSlash > 0) {
          tfDir = normalizedFilePath.slice(0, lastSlash);
        } else if (activePatchKey) {
          tfDir = reposDir + '/' + activePatchKey;
        }
      } else if (activePatchKey) {
        tfDir = reposDir + '/' + activePatchKey;
      }
      cliEl.textContent = 'tf-sim remediate --policy ' + polPath + ' --plan ' + planPath + ' --tf-dir ' + tfDir;
    } else {
      cliEl.textContent = 'tf-sim backtest --policy ' + polPath + ' --plans-dir ' + corpusDir;
    }
    cliEl.title = cliEl.textContent;
  }

  function setView(viewName, options) {
    const opts = options || {};
    const targetPanelId = 'panel-' + viewName;
    const activeEl = document.activeElement;
    let activeElementInHidingPanel = false;

    if (activeEl) {
      stagePanels.forEach(function (panel) {
        if (panel.id !== targetPanelId && panel.contains(activeEl)) {
          activeElementInHidingPanel = true;
        }
      });
    }

    root.setAttribute('data-view', viewName);

    let activeTab = null;
    stageTabs.forEach(function (btn) {
      const isSelected = btn.getAttribute('data-set-view') === viewName;
      btn.setAttribute('aria-selected', isSelected ? 'true' : 'false');
      btn.setAttribute('tabindex', isSelected ? '0' : '-1');
      if (isSelected) {
        activeTab = btn;
      }
    });

    stagePanels.forEach(function (panel) {
      panel.hidden = panel.id !== targetPanelId;
    });

    updateCliPreview(viewName);

    if (viewName === 'verify') {
      ensureSchemasLoadedForStageB();
    }

    if (opts.focusTarget === 'tab') {
      if (activeTab && typeof activeTab.focus === 'function') {
        activeTab.focus();
      }
    } else if (opts.focusTarget === 'panel-heading' || activeElementInHidingPanel) {
      const heading = document.getElementById('heading-' + viewName);
      if (heading && typeof heading.focus === 'function') {
        heading.focus();
      }
    }
  }

  function parseUnifiedDiffLines(unifiedDiff) {
    if (!unifiedDiff) return null;
    const rawLines = unifiedDiff.replace(/\r\n/g, '\n').split('\n');
    const parsed = [];
    let oldLn = 1;
    let newLn = 1;
    let inHunk = false;

    for (let i = 0; i < rawLines.length; i++) {
      const line = rawLines[i];
      if (line.startsWith('\x2d\x2d\x2d ') || line.startsWith('+++ ')) {
        continue;
      }
      const hunkMatch = line.match(/^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
      if (hunkMatch) {
        oldLn = parseInt(hunkMatch[1], 10);
        newLn = parseInt(hunkMatch[2], 10);
        inHunk = true;
        continue;
      }
      if (!inHunk) continue;
      if (line === '' && i === rawLines.length - 1) continue;

      if (line.startsWith('+')) {
        parsed.push(['+' + newLn, '+ ' + line.slice(1), 'line-add']);
        newLn++;
      } else if (line.startsWith('-')) {
        parsed.push(['-' + oldLn, '- ' + line.slice(1), 'line-del']);
        oldLn++;
      } else if (line.startsWith(' ')) {
        parsed.push([String(newLn), line.slice(1), '']);
        oldLn++;
        newLn++;
      }
    }
    return parsed.length > 0 ? parsed : null;
  }

  function bindPatchSelectButtons() {
    document.querySelectorAll('[data-select-patch]').forEach(function (btn) {
      btn.onclick = function () {
        renderPatch(btn.getAttribute('data-select-patch'));
      };
    });
  }

  function renderSkippedDiagnosticsPanel() {
    const panel = document.getElementById('rem-skipped-panel');
    const countEl = document.getElementById('rem-skipped-count');
    const listEl = document.getElementById('rem-skipped-list');
    if (!panel || !countEl || !listEl) return;

    if (liveSkipped.length > 0) {
      panel.hidden = false;
      countEl.textContent = String(liveSkipped.length);
      listEl.innerHTML = liveSkipped.map(function (d) {
        const reason = escapeHtml(d.reason || 'manual_review');
        const addr = escapeHtml(d.resource_address || '');
        const ruleId = escapeHtml(d.rule_id || 'UNKNOWN');
        const detail = escapeHtml(d.detail || '');
        const guidance = d.guidance ? (' <span>Guidance: ' + escapeHtml(d.guidance) + '</span>') : '';
        return '<div style="margin-top:0.35rem;"><code>[' + reason + ']</code> <code>' + addr + '</code> (<code>' + ruleId + '</code>) — ' + detail + guidance + '</div>';
      }).join('');
    } else {
      panel.hidden = true;
      countEl.textContent = '0';
      listEl.innerHTML = '';
    }
  }

  function renderPatch(key) {
    const keys = Object.keys(livePatches);
    const titleEl = document.getElementById('patch-file-title');
    const addrEl = document.getElementById('rem-resource-addr');
    const attrEl = document.getElementById('rem-attr-path');
    const container = document.getElementById('hcl-diff-container');

    if (keys.length === 0) {
      activePatchKey = '';
      if (liveSkipped.length > 0) {
        const firstSkip = liveSkipped[0];
        if (titleEl) titleEl.textContent = 'Manual Review Required (' + liveSkipped.length + ' Skipped)';
        if (addrEl) addrEl.innerHTML = '<code>' + escapeHtml(firstSkip.resource_address || '') + '</code>';
        if (attrEl) attrEl.innerHTML = '<code>' + escapeHtml(firstSkip.reason || 'manual_review') + '</code>';
        if (container) {
          const lines = [];
          liveSkipped.forEach(function (d) {
            lines.push('# [' + (d.reason || 'manual_review') + '] ' + (d.resource_address || '') + ' (' + (d.rule_id || 'UNKNOWN') + '): ' + (d.detail || ''));
            if (d.guidance) {
              lines.push('#   Guidance: ' + d.guidance);
            }
          });
          container.innerHTML = lines.map(function (lineText, idx) {
            return '<div class="code-line"><span class="code-ln">' + (idx + 1) + '</span><span class="code-src">' + escapeHtml(lineText) + '</span></div>';
          }).join('');
        }
      } else {
        if (titleEl) titleEl.textContent = 'No HCL Patches Staged';
        if (addrEl) addrEl.innerHTML = '<code>None (0 violations or no matching .tf files)</code>';
        if (attrEl) attrEl.innerHTML = '<code>N/A</code>';
        if (container) {
          container.innerHTML = '<div class="code-line"><span class="code-ln">1</span><span class="code-src"># No surgical HCL patches are currently staged. Upload .tf files alongside violating plan.json files to generate hclwrite diffs.</span></div>';
        }
      }
      updateStageCApplyControls();
      updateCliPreview(root.getAttribute('data-view') || 'backtest');
      return;
    }

    activePatchKey = (key && key in livePatches) ? key : keys[0];
    document.querySelectorAll('[data-select-patch]').forEach(function (btn) {
      btn.setAttribute('aria-pressed', btn.getAttribute('data-select-patch') === activePatchKey ? 'true' : 'false');
    });
    const p = livePatches[activePatchKey];
    if (!p) return;

    if (titleEl) titleEl.textContent = p.title;
    if (addrEl) addrEl.innerHTML = '<code>' + escapeHtml(p.addr) + '</code>';
    if (attrEl) attrEl.innerHTML = '<code>' + escapeHtml(p.attr) + '</code>';
    if (container) {
      container.innerHTML = p.lines.map(function (l) {
        let srCue = '';
        if (l[2] === 'line-add') {
          srCue = '<span class="sr-only">Added: </span>';
        } else if (l[2] === 'line-del') {
          srCue = '<span class="sr-only">Removed: </span>';
        }
        const clsAttr = l[2] ? (' ' + l[2]) : '';
        return '<div class="code-line' + clsAttr + '"><span class="code-ln">' + escapeHtml(l[0]) + '</span><span class="code-src">' + srCue + escapeHtml(l[1]) + '</span></div>';
      }).join('');
    }
    updateStageCApplyControls();
    updateCliPreview(root.getAttribute('data-view') || 'backtest');
  }

  function invalidateSchemaCache() {
    schemaCacheByPath = {};
    schemaFetchInFlight = {};
    schemaCacheEpoch += 1;
  }

  function getSchemaDisplayName(schemaPath) {
    const cleaned = String(schemaPath || '').replace(/\\/g, '/').trim();
    if (!cleaned) return 'None loaded';
    const parts = cleaned.split('/');
    return parts[parts.length - 1] || cleaned;
  }

  function resolvePolicyRelPath(policyName) {
    const name = String(policyName || '').trim();
    if (!name) return activePolicyRelPath || '';
    if (name.indexOf('/') !== -1) return name;
    const rel = String(activePolicyRelPath || '').replace(/\\/g, '/').trim();
    const slashIdx = rel.lastIndexOf('/');
    if (slashIdx !== -1) {
      return rel.slice(0, slashIdx + 1) + name;
    }
    return activeCustomUploaded ? ('policies/' + name) : name;
  }

  function isFixtureDiagnostic(d) {
    return Boolean(d && typeof d.resource_type === 'string' && d.resource_type.indexOf('fixture:') === 0);
  }

  function jumpToRegoLine(lineNum) {
    const ln = parseInt(lineNum, 10);
    if (!ln || ln < 1) return;
    const code = document.getElementById('rego-code-container');
    if (!code) return;
    code.querySelectorAll('.code-line.line-jump-highlight').forEach(function (el) {
      el.classList.remove('line-jump-highlight');
    });
    const targetLine = document.getElementById('rego-line-' + ln) || code.querySelector('.code-line[data-line="' + ln + '"]');
    if (targetLine) {
      targetLine.classList.add('line-jump-highlight');
      if (typeof targetLine.scrollIntoView === 'function') {
        targetLine.scrollIntoView({ behavior: 'smooth', block: 'center' });
      }
    }
  }

  function bindDiagnosticJumpHandlers(banner) {
    if (!banner) return;
    banner.querySelectorAll('[data-jump-line]').forEach(function (el) {
      el.addEventListener('click', function (ev) {
        ev.stopPropagation();
        jumpToRegoLine(el.getAttribute('data-jump-line'));
      });
    });
  }

  function flattenResourceSchemaPaths(resSchema, prefix) {
    const entries = [];
    if (!resSchema || typeof resSchema !== 'object') return entries;

    const attrs = resSchema.attributes && typeof resSchema.attributes === 'object' ? resSchema.attributes : {};
    Object.keys(attrs).sort().forEach(function (attrKey) {
      const def = attrs[attrKey] || {};
      const attrName = def.name || attrKey;
      const fullPath = prefix ? (prefix + '.' + attrName) : attrName;
      entries.push({
        path: fullPath,
        type: def.type || 'any'
      });
    });

    const blocks = resSchema.nested_blocks && typeof resSchema.nested_blocks === 'object' ? resSchema.nested_blocks : {};
    Object.keys(blocks).sort().forEach(function (blockKey) {
      const nested = blocks[blockKey];
      const blockPath = prefix ? (prefix + '.' + blockKey) : blockKey;
      const nestedEntries = flattenResourceSchemaPaths(nested, blockPath);
      if (nestedEntries.length > 0) {
        nestedEntries.forEach(function (item) { entries.push(item); });
      } else {
        entries.push({ path: blockPath, type: 'block' });
      }
    });

    return entries;
  }

  function renderFixtureAssertions(diagnostics) {
    const metaEl = document.getElementById('fixture-assertions-meta');
    if (!metaEl) return;

    const fixtureDiags = Array.isArray(diagnostics) ? diagnostics.filter(isFixtureDiagnostic) : [];
    if (fixtureDiags.length > 0) {
      metaEl.innerHTML = fixtureDiags.map(function (d) {
        const kind = escapeHtml(d.resource_type || 'fixture');
        const path = escapeHtml(d.invalid_path || d.attribute_path || '');
        const msg = escapeHtml(d.message || 'Fixture assertion failed.');
        return '<div class="fixture-diag-item">&#10007; <code>' + kind + '</code>' +
          (path ? (' <code>' + path + '</code>') : '') +
          ' &mdash; ' + msg + '</div>';
      }).join('');
      return;
    }

    if (activeWorkspaceEmpty) {
      metaEl.textContent = 'No workspace loaded. Configure CLI fixture assertions with --pass-fixtures or --fail-fixtures.';
      return;
    }

    metaEl.innerHTML = 'No CLI fixture assertions are configured for this workspace. Use <code>tf-sim verify --pass-fixtures / --fail-fixtures</code> to run fixture assertions.';
  }

  function updateSchemaSubtitleAndHeading(schemaCount) {
    const subtitleEl = document.getElementById('verify-subtitle-schema');
    const headingEl = document.getElementById('schema-pane-heading');
    const badgeEl = document.getElementById('schema-count-badge');
    const displayName = activeWorkspaceEmpty ? 'None loaded' : getSchemaDisplayName(activeSchemaPath);

    if (subtitleEl) {
      subtitleEl.textContent = activeWorkspaceEmpty ? 'provider schema' : (activeSchemaPath || displayName);
    }
    if (headingEl) {
      headingEl.textContent = activeWorkspaceEmpty ? 'Provider Schema Tree' : ('Provider Schema Tree · ' + displayName);
    }
    if (badgeEl && typeof schemaCount === 'number') {
      badgeEl.textContent = schemaCount + ' Resource Schema' + (schemaCount === 1 ? '' : 's') + ' Loaded';
    }
  }

  function renderSchemaExplorer(schemas, diagnostics, options) {
    const opts = options || {};
    const listEl = document.getElementById('schema-tree-list');
    const badgeEl = document.getElementById('schema-count-badge');
    if (!listEl) return;

    if (opts.loading) {
      updateSchemaSubtitleAndHeading();
      if (badgeEl) badgeEl.textContent = 'Loading Schemas...';
      listEl.innerHTML = '<li class="schema-item"><div class="provider-meta">Loading provider schemas from workspace...</div></li>';
      return;
    }

    if (opts.error) {
      updateSchemaSubtitleAndHeading(0);
      listEl.innerHTML = '<li class="schema-item schema-item-error"><div class="provider-meta">' + escapeHtml(opts.error) + '</div></li>';
      return;
    }

    if (activeWorkspaceEmpty || !schemas || typeof schemas !== 'object') {
      updateSchemaSubtitleAndHeading(0);
      listEl.innerHTML = '<li class="schema-item"><div class="provider-meta">No provider schemas loaded. Upload a Terraform provider schema JSON or load the sample corpus.</div></li>';
      return;
    }

    const resourceTypes = Object.keys(schemas).sort();
    updateSchemaSubtitleAndHeading(resourceTypes.length);

    const diagsByResource = {};
    (Array.isArray(diagnostics) ? diagnostics : []).forEach(function (d) {
      if (!d || isFixtureDiagnostic(d)) return;
      const rt = d.resource_type || '';
      if (!rt) return;
      if (!diagsByResource[rt]) diagsByResource[rt] = [];
      diagsByResource[rt].push(d);
    });

    if (resourceTypes.length === 0) {
      listEl.innerHTML = '<li class="schema-item"><div class="provider-meta">Provider schema file contains 0 resource schemas.</div></li>';
      return;
    }

    const itemsHtml = resourceTypes.map(function (resType) {
      const resSchema = schemas[resType];
      const flatAttrs = flattenResourceSchemaPaths(resSchema, '');
      const matchingDiags = diagsByResource[resType] || [];

      const validHtml = flatAttrs.map(function (entry) {
        return '<li class="schema-attr-valid">&#10003; <code>' + escapeHtml(entry.path) + '</code> : <code>' + escapeHtml(entry.type) + '</code></li>';
      }).join('');

      const invalidHtml = matchingDiags.map(function (d) {
        const invalidPath = d.invalid_path || d.attribute_path || '';
        const lineSuffix = d.line ? (' (Line ' + escapeHtml(d.line) + ')') : '';
        return '<li class="schema-attr-invalid">&#10007; <code>' + escapeHtml(invalidPath || 'unknown') + '</code> : <strong>UNDEFINED' + lineSuffix + '</strong></li>';
      }).join('');

      const attrCountLabel = flatAttrs.length + ' attr' + (flatAttrs.length === 1 ? '' : 's');
      return (
        '<li class="schema-item' + (matchingDiags.length > 0 ? ' schema-item-error' : '') + '">' +
          '<strong>' + escapeHtml(resType) + '</strong> <span class="code-inline">' + escapeHtml(attrCountLabel) + '</span>' +
          '<ul class="schema-attr-list">' + validHtml + invalidHtml + '</ul>' +
        '</li>'
      );
    });

    Object.keys(diagsByResource).sort().forEach(function (rt) {
      if (Object.prototype.hasOwnProperty.call(schemas, rt)) return;
      const unmatchedHtml = diagsByResource[rt].map(function (d) {
        const invalidPath = d.invalid_path || d.attribute_path || '';
        const lineSuffix = d.line ? (' (Line ' + escapeHtml(d.line) + ')') : '';
        return '<li class="schema-attr-invalid">&#10007; <code>' + escapeHtml(invalidPath || rt) + '</code> : <strong>UNDEFINED' + lineSuffix + '</strong></li>';
      }).join('');
      itemsHtml.push(
        '<li class="schema-item schema-item-error">' +
          '<strong>' + escapeHtml(rt) + '</strong> <span class="code-inline">not in schema</span>' +
          '<ul class="schema-attr-list">' + unmatchedHtml + '</ul>' +
        '</li>'
      );
    });

    listEl.innerHTML = itemsHtml.join('');
  }

  async function ensureSchemasLoadedForStageB() {
    if (activeWorkspaceEmpty || !activeSchemaPath) {
      renderSchemaExplorer(null, activeDiagnostics);
      return;
    }

    const cacheKey = activeSchemaPath;
    if (Object.prototype.hasOwnProperty.call(schemaCacheByPath, cacheKey)) {
      renderSchemaExplorer(schemaCacheByPath[cacheKey], activeDiagnostics);
      return;
    }

    if (schemaFetchInFlight[cacheKey]) {
      return schemaFetchInFlight[cacheKey];
    }

    const fetchEpoch = schemaCacheEpoch;
    renderSchemaExplorer(null, activeDiagnostics, { loading: true });

    const reqPromise = (async function () {
      try {
        const res = await fetch('/api/workspace?include_schemas=true');
        if (!res.ok) {
          throw new Error('HTTP ' + res.status);
        }
        const wsData = await res.json();
        const loadedSchemas = (wsData && wsData.schemas && typeof wsData.schemas === 'object') ? wsData.schemas : {};
        const resolvedPath = (wsData && wsData.schema_path) ? wsData.schema_path : cacheKey;
        if (fetchEpoch === schemaCacheEpoch) {
          schemaCacheByPath[cacheKey] = loadedSchemas;
          schemaCacheByPath[resolvedPath] = loadedSchemas;
          if (activeSchemaPath === cacheKey || activeSchemaPath === resolvedPath) {
            renderSchemaExplorer(loadedSchemas, activeDiagnostics);
          }
        }
      } catch (err) {
        if (fetchEpoch === schemaCacheEpoch && activeSchemaPath === cacheKey) {
          renderSchemaExplorer(null, activeDiagnostics, {
            error: 'Failed to load provider schemas (' + (err && err.message ? err.message : 'network error') + ').'
          });
        }
      } finally {
        delete schemaFetchInFlight[cacheKey];
      }
    })();

    schemaFetchInFlight[cacheKey] = reqPromise;
    return reqPromise;
  }

  function renderPolicyPicker(availablePolicies, activeName, isEmpty) {
    const picker = document.getElementById('verify-policy-picker');
    if (!picker) return;

    const policies = Array.isArray(availablePolicies) ? availablePolicies.filter(Boolean) : [];
    if (isEmpty || policies.length === 0) {
      picker.innerHTML = '<span class="code-inline">No policies loaded</span>';
      return;
    }

    picker.innerHTML = policies.map(function (polName) {
      const isSelected = polName === activeName;
      return (
        '<button type="button" class="deep-link-btn" data-select-policy="' + escapeHtml(polName) + '" aria-pressed="' + (isSelected ? 'true' : 'false') + '">' +
          escapeHtml(polName) +
        '</button>'
      );
    }).join('');

    picker.querySelectorAll('[data-select-policy]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        selectAndVerifyPolicy(btn.getAttribute('data-select-policy'));
      });
    });
  }

  async function selectAndVerifyPolicy(policyName) {
    if (!policyName || activeWorkspaceEmpty) return;
    const targetRelPath = resolvePolicyRelPath(policyName);
    const activeBtn = document.querySelector('#verify-policy-picker [data-select-policy="' + CSS.escape(policyName) + '"]');
    if (activeBtn) activeBtn.setAttribute('aria-busy', 'true');

    try {
      if (activeCustomUploaded) {
        const res = await fetch('/api/verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            policy_path: targetRelPath,
            schema_path: activeSchemaPath
          })
        });
        if (res.ok) {
          const data = await res.json();
          if (data.active_policy) activePolicyRelPath = data.active_policy;
          if (data.active_policy_name) activePolicyFile = data.active_policy_name;
          activeDiagnostics = Array.isArray(data.diagnostics) ? data.diagnostics : [];
          if (data.raw_policy_source !== undefined && activePolicyFile) {
            policySources[activePolicyFile] = data.raw_policy_source;
          }
          const polPill = document.getElementById('active-policy-pill');
          if (polPill) polPill.textContent = activePolicyFile;
          renderPolicyPicker(activeAvailablePolicies, activePolicyFile, false);
          renderPolicySourceLines(activePolicyFile, data.raw_policy_source || policySources[activePolicyFile] || '', activeDiagnostics);
          renderFixtureAssertions(activeDiagnostics);
          if (Object.prototype.hasOwnProperty.call(schemaCacheByPath, activeSchemaPath)) {
            renderSchemaExplorer(schemaCacheByPath[activeSchemaPath], activeDiagnostics);
          } else if (root.getAttribute('data-view') === 'verify') {
            ensureSchemasLoadedForStageB();
          }
          updateCliPreview(root.getAttribute('data-view') || 'verify');
          return;
        }
      } else {
        const res = await fetch('/api/workspace/configure', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            mode: 'paths',
            policy_path: targetRelPath,
            schema_path: activeSchemaPath,
            corpus_dir: activeCorpusDir,
            repos_dir: activeReposDir
          })
        });
        if (res.ok) {
          const ws = await res.json();
          renderFullWorkspaceFromAPI(ws);
          return;
        }
      }
      announceStatus('Failed to load policy ' + policyName + '.', 'assertive');
    } catch (_err) {
      announceStatus('Network error while loading policy ' + policyName + '.', 'assertive');
    } finally {
      if (activeBtn) activeBtn.removeAttribute('aria-busy');
    }
  }

  function renderPolicySourceLines(policyFile, sourceText, diagnostics, options) {
    const isBroken = (diagnostics && diagnostics.length > 0) || policyFile === 'broken_fail_open.rego';
    const shouldAnnounce = !options || options.announce !== false;
    const banner = document.getElementById('verify-diag-banner');
    const badge = document.getElementById('rego-ast-badge');
    const title = document.getElementById('rego-pane-title');
    const code = document.getElementById('rego-code-container');
    const textarea = document.getElementById('rego-live-textarea');

    document.querySelectorAll('[data-select-policy]').forEach(function (btn) {
      btn.setAttribute('aria-pressed', btn.getAttribute('data-select-policy') === policyFile ? 'true' : 'false');
    });

    if (title) {
      title.textContent = activePolicyRelPath || ('testdata/policies/' + policyFile);
    }

    if (sourceText !== null && sourceText !== undefined && textarea && document.activeElement !== textarea) {
      textarea.value = sourceText;
    }

    if (diagnostics && diagnostics.length > 0) {
      const firstDiag = diagnostics[0];
      const lineNum = (firstDiag && firstDiag.line) || 1;
      const attrPath = (firstDiag && (firstDiag.invalid_path || firstDiag.attribute_path)) || '';
      const resType = (firstDiag && firstDiag.resource_type) || '';
      if (banner) {
        banner.hidden = false;
        const countLabel = diagnostics.length + ' schema error' + (diagnostics.length === 1 ? '' : 's');
        const listItems = diagnostics.map(function (d, idx) {
          const diagId = 'diag-item-' + (idx + 1);
          const hasLine = Boolean(d && d.line);
          const lineLabel = hasLine ? ('Line ' + escapeHtml(d.line)) : 'Line ?';
          const itemAttrPath = (d && (d.invalid_path || d.attribute_path)) || '';
          const itemResType = (d && d.resource_type) || '';
          const msg = (d && d.message) || 'Attribute does not exist in provider schema.';
          let detailHtml = hasLine
            ? '<button type="button" class="diagnostic-jump-btn" data-jump-line="' + escapeHtml(d.line) + '">' + lineLabel + '</button>'
            : '<strong>' + lineLabel + '</strong>';
          if (itemAttrPath) {
            detailHtml += ': <code>' + escapeHtml(itemAttrPath) + '</code>';
          }
          if (itemResType) {
            detailHtml += ' on <code>' + escapeHtml(itemResType) + '</code>';
          }
          detailHtml += ' &mdash; ' + escapeHtml(msg);
          return '<li id="' + diagId + '" class="diagnostic-item"' + (hasLine ? (' data-jump-line="' + escapeHtml(d.line) + '"') : '') + '>' + detailHtml + '</li>';
        }).join('');
        banner.innerHTML =
          '<div class="diagnostic-banner-heading">' +
            '<strong>[FAIL-OPEN SCHEMA ERROR]</strong> ' +
            escapeHtml(countLabel) +
            ' in <code>' +
            escapeHtml(policyFile) +
            '</code>. Standard OPA silently evaluates undefined paths as <code>PASS</code>.' +
          '</div>' +
          '<ul class="diagnostic-list">' + listItems + '</ul>';
        bindDiagnosticJumpHandlers(banner);
      }
      if (badge) {
        badge.className = 'badge-stamp stamp-blocked';
        badge.textContent = '[SCHEMA ERROR] ' + diagnostics.length + ' UNDEFINED ATTRIBUTE' + (diagnostics.length === 1 ? '' : 'S');
      }
      if (shouldAnnounce) {
        announceStatus(
          'Fail-open schema error: ' +
            diagnostics.length +
            ' undefined attribute' +
            (diagnostics.length === 1 ? '' : 's') +
            ' in ' +
            policyFile +
            ' at line ' +
            lineNum +
            (attrPath ? (' (' + attrPath + (resType ? (' on ' + resType) : '') + ')') : '') +
            '.',
          'assertive'
        );
      }
    } else if (isBroken) {
      if (banner) {
        banner.hidden = false;
        banner.innerHTML =
          '<div class="diagnostic-banner-heading">' +
            '<strong>[FAIL-OPEN SCHEMA ERROR]</strong> 2 schema errors in <code>' +
            escapeHtml(policyFile) +
            '</code>. Standard OPA silently evaluates undefined paths as <code>PASS</code>.' +
          '</div>' +
          '<ul class="diagnostic-list">' +
            '<li id="diag-item-1" class="diagnostic-item" data-jump-line="14"><button type="button" class="diagnostic-jump-btn" data-jump-line="14">Line 14</button>: <code>https_only_enabled</code> on <code>azurerm_storage_account</code> &mdash; Attribute does not exist in provider schema.</li>' +
            '<li id="diag-item-2" class="diagnostic-item" data-jump-line="30"><button type="button" class="diagnostic-jump-btn" data-jump-line="30">Line 30</button>: <code>invalid_encrypt</code> on <code>aws_s3_bucket</code> &mdash; Attribute does not exist in provider schema.</li>' +
          '</ul>';
        bindDiagnosticJumpHandlers(banner);
      }
      if (badge) {
        badge.className = 'badge-stamp stamp-blocked';
        badge.textContent = '[SCHEMA ERROR] 2 UNDEFINED ATTRIBUTES';
      }
      if (shouldAnnounce) {
        announceStatus(
          'Fail-open schema error: undefined attribute https_only_enabled on azurerm_storage_account in ' + policyFile + '.',
          'assertive'
        );
      }
    } else {
      if (banner) {
        banner.hidden = true;
        banner.innerHTML = '';
      }
      if (badge) {
        badge.className = 'badge-stamp stamp-pass';
        badge.textContent = '[AST VALID] 0 SCHEMA TYPOS';
      }
    }

    if (sourceText && code) {
      const errLines = {};
      if (diagnostics) {
        diagnostics.forEach(function (d, idx) {
          if (d && d.line) {
            if (!errLines[d.line]) errLines[d.line] = [];
            errLines[d.line].push({ diag: d, diagId: 'diag-item-' + (idx + 1) });
          }
        });
      }
      const rawLines = sourceText.replace(/\r\n/g, '\n').split('\n');
      if (rawLines.length > 0 && rawLines[rawLines.length - 1] === '') {
        rawLines.pop();
      }
      code.innerHTML = rawLines.map(function (lineText, idx) {
        const ln = idx + 1;
        const lineDiags = errLines[ln];
        if (lineDiags && lineDiags.length > 0) {
          const summaryParts = lineDiags.map(function (entry) {
            const d = entry.diag;
            const itemAttrPath = (d && (d.invalid_path || d.attribute_path)) || '';
            const itemResType = (d && d.resource_type) ? (' on ' + d.resource_type) : '';
            const msg = (d && d.message) || 'Attribute does not exist in provider schema.';
            return (itemAttrPath ? (itemAttrPath + itemResType + ': ') : '') + msg;
          });
          const srText = 'Error on line ' + ln + ': ' + summaryParts.join('; ') + ' ';
          const targetId = lineDiags[0].diagId;
          const markerHtml =
            '<a class="line-error-badge" href="#' + escapeHtml(targetId) + '">' +
              '<span aria-hidden="true">[ERR]</span>' +
              '<span class="sr-only">' + escapeHtml(srText) + '</span>' +
            '</a>';
          return '<div id="rego-line-' + ln + '" data-line="' + ln + '" class="code-line line-error"><span class="code-ln">' + ln + '</span><span class="code-src">' + markerHtml + escapeHtml(lineText) + '</span></div>';
        }
        return '<div id="rego-line-' + ln + '" data-line="' + ln + '" class="code-line"><span class="code-ln">' + ln + '</span><span class="code-src">' + escapeHtml(lineText) + '</span></div>';
      }).join('');
      return;
    }

    if (!code) return;
    if (policyFile === 'No policy loaded') {
      code.innerHTML = '<div class="code-line"><span class="code-ln">1</span><span class="code-src"># No Rego policy loaded. Click "+ Load / Upload Files" in the top bar to upload a .rego policy.</span></div>';
      return;
    }
    if (isBroken) {
      code.innerHTML = [
        ['1', 'package tfsim', '', ''],
        ['3', 'import rego.v1', '', ''],
        ['9', '# Silent Fail-Open Bug 1: Typo in attribute name (https_only_enabled)', '', ''],
        ['10', 'deny contains violation if {', '', ''],
        ['11', '  some rc in input.resource_changes', '', ''],
        ['12', '  rc.type == "azurerm_storage_account"', 'line-error', 'diag-item-1'],
        ['13', '  not is_delete(rc)', '', ''],
        ['14', '  rc.change.after.https_only_enabled == false  # <\x2d\x2d ERROR: attribute undefined in azurerm schema', 'line-error', 'diag-item-1'],
        ['15', '  violation := {"rule_id": "AZURE-STORAGE-BROKEN-001", "severity": "HIGH"}', '', ''],
        ['23', '}', '', ''],
        ['28', '  rc.type == "aws_s3_bucket"', 'line-error', 'diag-item-2'],
        ['30', '  rc.change.after.server_side_encryption_configuration[_].rule[_].invalid_encrypt == true', 'line-error', 'diag-item-2']
      ].map(function (l) {
        if (l[2] === 'line-error') {
          const srText = 'Error on line ' + l[0] + ': undefined schema attribute. ';
          const markerHtml =
            '<a class="line-error-badge" href="#' + escapeHtml(l[3] || 'diag-item-1') + '">' +
              '<span aria-hidden="true">[ERR]</span>' +
              '<span class="sr-only">' + escapeHtml(srText) + '</span>' +
            '</a>';
          return '<div id="rego-line-' + escapeHtml(l[0]) + '" data-line="' + escapeHtml(l[0]) + '" class="code-line line-error"><span class="code-ln">' + escapeHtml(l[0]) + '</span><span class="code-src">' + markerHtml + escapeHtml(l[1]) + '</span></div>';
        }
        return '<div id="rego-line-' + escapeHtml(l[0]) + '" data-line="' + escapeHtml(l[0]) + '" class="code-line"><span class="code-ln">' + escapeHtml(l[0]) + '</span><span class="code-src">' + escapeHtml(l[1]) + '</span></div>';
      }).join('');
    } else {
      code.innerHTML = [
        ['1', 'package tfsim', ''],
        ['3', 'import rego.v1', ''],
        ['42', '# Azure Storage Account: Require HTTPS traffic only enabled', ''],
        ['43', 'deny contains violation if {', ''],
        ['44', '  some rc in input.resource_changes', ''],
        ['45', '  rc.type == "azurerm_storage_account"', ''],
        ['47', '  rc.change.after.https_traffic_only_enabled == false', ''],
        ['48', '  violation := {"rule_id": "AZURE-STORAGE-HTTPS-001", "severity": "HIGH"}', ''],
        ['61', '}', '']
      ].map(function (l) {
        return '<div id="rego-line-' + escapeHtml(l[0]) + '" data-line="' + escapeHtml(l[0]) + '" class="code-line ' + l[2] + '"><span class="code-ln">' + l[0] + '</span><span class="code-src">' + escapeHtml(l[1]) + '</span></div>';
      }).join('');
    }
  }

  function applyProviderFilter(prov, options) {
    activeFilterProvider = prov || 'all';
    filterBtns.forEach(function (b) {
      b.setAttribute('aria-pressed', b.getAttribute('data-filter-provider') === activeFilterProvider ? 'true' : 'false');
    });
    let visibleCount = 0;
    document.querySelectorAll('#backtest-tbody tr[data-provider]').forEach(function (row) {
      const show = activeFilterProvider === 'all' || row.getAttribute('data-provider') === activeFilterProvider;
      row.style.display = show ? '' : 'none';
      if (show) visibleCount++;
    });
    if (options && options.announce) {
      const labelMap = { all: 'all providers', aws: 'AWS', azurerm: 'Azure', google: 'GCP' };
      const provLabel = labelMap[activeFilterProvider] || activeFilterProvider;
      announceStatus(
        'Showing ' + visibleCount + ' ' + (visibleCount === 1 ? 'repository' : 'repositories') + ' for ' + provLabel + '.',
        'polite'
      );
    }
  }

  function setLoaderDrawerOpen(open, triggerEl) {
    const loaderDrawer = document.getElementById('workspace-loader-drawer');
    const openLoaderBtn = document.getElementById('btn-open-loader');
    if (!loaderDrawer) return;
    const wasOpen = !loaderDrawer.hidden;
    const isOpen = open === undefined ? loaderDrawer.hidden : Boolean(open);
    if (isOpen) {
      if (triggerEl) {
        lastLoaderTrigger = triggerEl;
      } else if (!wasOpen) {
        lastLoaderTrigger = openLoaderBtn || null;
      }
    }
    loaderDrawer.hidden = !isOpen;
    loaderDrawer.style.display = isOpen ? 'block' : 'none';
    document.querySelectorAll('[data-open-loader]').forEach(function (el) {
      el.setAttribute('aria-expanded', isOpen ? 'true' : 'false');
    });
    if (isOpen) {
      if (typeof loaderDrawer.scrollIntoView === 'function') {
        loaderDrawer.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      }
      const focusTarget =
        document.getElementById('upload-plan-files') ||
        loaderDrawer.querySelector('input, button, select, textarea, a[href], [tabindex]:not([tabindex="-1"])');
      if (focusTarget && typeof focusTarget.focus === 'function') {
        focusTarget.focus({ preventScroll: false });
      }
    } else if (wasOpen) {
      const returnFocusTarget =
        (lastLoaderTrigger && lastLoaderTrigger.isConnected && !lastLoaderTrigger.hidden) ? lastLoaderTrigger : openLoaderBtn;
      lastLoaderTrigger = null;
      if (returnFocusTarget && returnFocusTarget.isConnected && typeof returnFocusTarget.focus === 'function') {
        returnFocusTarget.focus();
      }
    }
  }

  function bindDynamicTableActions() {
    document.querySelectorAll('#backtest-tbody [data-open-patch]').forEach(function (btn) {
      btn.onclick = function (ev) {
        ev.stopPropagation();
        renderPatch(btn.getAttribute('data-open-patch'));
        setView('remediate', { focusTarget: 'panel-heading' });
      };
    });
    document.querySelectorAll('#backtest-tbody [data-goto-view]').forEach(function (btn) {
      btn.onclick = function (ev) {
        ev.stopPropagation();
        setView(btn.getAttribute('data-goto-view'), { focusTarget: 'panel-heading' });
      };
    });
    const emptyDemoBtn = document.getElementById('btn-empty-load-demo');
    if (emptyDemoBtn) {
      emptyDemoBtn.onclick = function () {
        syncFromServerState('violations-detected');
      };
    }
  }

  function renderSnapshotRowsTable(rows, stateName, isEmptyWorkspace) {
    const tbody = document.getElementById('backtest-tbody');
    if (!tbody) return;

    if (isEmptyWorkspace || !rows || rows.length === 0) {
      tbody.innerHTML =
        '<tr>' +
          '<td colspan="6" class="empty-ledger-cell">' +
            '<div><strong>0 Terraform Plan Snapshots Loaded</strong></div>' +
            '<div style="margin-top:0.35rem;">Pass your own <code>plan.json</code>, <code>.rego</code>, and <code>.tf</code> files using the browser uploader, or load the 3-cloud sample corpus.</div>' +
            '<div class="verdict-actions" style="justify-content:center; margin-top:0.85rem;">' +
              '<button type="button" class="tactile-btn cta-primary" id="btn-empty-open-loader" data-open-loader="open" aria-expanded="false" aria-controls="workspace-loader-drawer">+ Upload / Configure Files</button>' +
              '<button type="button" class="tactile-btn" id="btn-empty-load-demo">Load Sample 3-Cloud Corpus (testdata/)</button>' +
            '</div>' +
          '</td>' +
        '</tr>';
      bindDynamicTableActions();
      return;
    }

    tbody.innerHTML = rows.map(function (r) {
      const provShort = r.provider || 'aws';
      const provBadgeLabel = r.provider_full
        ? r.provider_full.replace('registry.terraform.io/', '')
        : ('hashicorp/' + provShort);
      const totalRes = r.total_resources || 0;
      const passRes = r.passed_resources !== undefined ? r.passed_resources : totalRes;
      const failRes = r.failed_resources !== undefined ? r.failed_resources : 0;
      const violations = r.violations || [];
      const firstV = violations.length > 0 ? violations[0] : null;
      const sev = firstV && firstV.severity ? firstV.severity.toUpperCase() : 'HIGH';

      let badgeCls = 'badge-stamp stamp-pass';
      let badgeTxt = '[PASS] 0 VIOLATIONS';
      let evalSub = passRes + ' pass · ' + failRes + ' fail';

      if (stateName === 'fail-open-caught') {
        if (provShort === 'google') {
          badgeCls = 'badge-stamp stamp-warn';
          badgeTxt = '[HALTED] UNVERIFIED';
          evalSub = 'Evaluation halted';
        } else {
          badgeCls = 'badge-stamp stamp-blocked';
          badgeTxt = '[FAIL-OPEN] SCHEMA ERR';
          evalSub = 'False pass blocked';
        }
      } else if (r.blocked || failRes > 0) {
        badgeCls = sev === 'MEDIUM' || sev === 'LOW' ? 'badge-stamp stamp-warn' : 'badge-stamp stamp-blocked';
        badgeTxt = '[BLOCKED] ' + failRes + ' ' + sev;
      }

      const ruleId = firstV ? firstV.rule_id : 'ALL-GUARDRAILS-PASS';
      const resAddr = firstV ? firstV.resource_address : 'All resources compliant';
      const patchKey = r.patch_key || r.repo_name;

      return (
        '<tr data-provider="' + escapeHtml(provShort) + '" data-row-patch="' + escapeHtml(patchKey) + '">' +
          '<th scope="row">' +
            '<div class="cell-stack">' +
              '<strong>' + escapeHtml(r.repo_name) + '</strong>' +
              '<span class="code-inline">' + escapeHtml(r.source_path) + '</span>' +
            '</div>' +
          '</th>' +
          '<td><span class="code-inline">' + escapeHtml(provBadgeLabel) + '</span></td>' +
          '<td class="tabular">' +
            '<div class="cell-stack">' +
              '<span>' + totalRes + ' resource' + (totalRes === 1 ? '' : 's') + '</span>' +
              '<span class="provider-meta">' + escapeHtml(evalSub) + '</span>' +
            '</div>' +
          '</td>' +
          '<td class="verdict-cell"><span class="' + badgeCls + '">' + escapeHtml(badgeTxt) + '</span></td>' +
          '<td>' +
            '<div class="cell-stack">' +
              '<span class="code-inline">' + escapeHtml(ruleId) + '</span>' +
              '<span class="mono-val">' + escapeHtml(resAddr) + '</span>' +
            '</div>' +
          '</td>' +
          '<td>' +
            '<div class="cell-actions">' +
              '<button type="button" class="deep-link-btn" data-open-patch="' + escapeHtml(patchKey) + '" aria-label="Preview HCL Patch for ' + escapeHtml(r.repo_name) + '">Preview HCL Patch &rarr;</button>' +
              '<button type="button" class="deep-link-btn" data-goto-view="verify" aria-label="Inspect Rule for ' + escapeHtml(r.repo_name) + '">Inspect Rule</button>' +
            '</div>' +
          '</td>' +
        '</tr>'
      );
    }).join('');

    bindDynamicTableActions();
    applyProviderFilter(activeFilterProvider);
  }

  function updateProviderFilterCountsAndStrip(rows, stateName, isEmptyWorkspace) {
    const counts = { all: 0, aws: 0, azurerm: 0, google: 0 };
    const violByProv = { aws: [], azurerm: [], google: [] };
    const resCountByProv = { aws: 0, azurerm: 0, google: 0 };

    if (!isEmptyWorkspace && Array.isArray(rows)) {
      counts.all = rows.length;
      rows.forEach(function (r) {
        const p = r.provider || 'aws';
        if (counts[p] !== undefined) counts[p]++;
        if (resCountByProv[p] !== undefined) resCountByProv[p] += (r.total_resources || 0);
        if (r.violations && r.violations.length > 0 && violByProv[p]) {
          r.violations.forEach(function (v) { violByProv[p].push(v); });
        }
      });
    }

    const labelMap = { all: 'All', aws: 'AWS', azurerm: 'Azure', google: 'GCP' };
    filterBtns.forEach(function (btn) {
      const k = btn.getAttribute('data-filter-provider');
      if (k && labelMap[k]) {
        btn.textContent = labelMap[k] + ' (' + (counts[k] || 0) + ')';
      }
    });

    const provAwsBadge = document.getElementById('prov-aws-badge');
    const provAzureBadge = document.getElementById('prov-azure-badge');
    const provGcpBadge = document.getElementById('prov-gcp-badge');

    function applyCardBadge(badgeEl, provKey, defaultLineErr) {
      if (!badgeEl) return;
      if (isEmptyWorkspace || counts.all === 0) {
        badgeEl.className = 'badge-stamp';
        badgeEl.textContent = '0 LOADED';
        return;
      }
      if (stateName === 'fail-open-caught') {
        if (provKey === 'google') {
          badgeEl.className = 'badge-stamp stamp-warn';
          badgeEl.textContent = 'UNVERIFIED';
        } else {
          badgeEl.className = 'badge-stamp stamp-blocked';
          badgeEl.textContent = 'SCHEMA ERROR (' + defaultLineErr + ')';
        }
        return;
      }
      const vList = violByProv[provKey] || [];
      if (vList.length === 0) {
        badgeEl.className = 'badge-stamp stamp-pass';
        badgeEl.textContent = resCountByProv[provKey] > 0 ? '0 VIOLATIONS (PASS)' : '0 RESOURCES';
      } else {
        const sev = (vList[0].severity || 'HIGH').toUpperCase();
        badgeEl.className = (sev === 'MEDIUM' || sev === 'LOW') ? 'badge-stamp stamp-warn' : 'badge-stamp stamp-blocked';
        badgeEl.textContent = vList.length + ' VIOLATION' + (vList.length === 1 ? '' : 'S') + ' (' + sev + ')';
      }
    }

    applyCardBadge(provAwsBadge, 'aws', 'LINE 30');
    applyCardBadge(provAzureBadge, 'azurerm', 'LINE 14');
    applyCardBadge(provGcpBadge, 'google', '');
  }

  function updateVerdictRemediateButton(patchCount, skippedCount) {
    const remediateBtn = document.getElementById('btn-verdict-remediate');
    if (!remediateBtn) return;
    const patches = Number(patchCount) || 0;
    const skipped = Number(skippedCount) || 0;
    if (patches > 0) {
      remediateBtn.textContent = 'Review ' + patches + ' Surgical HCL ' + (patches === 1 ? 'Patch' : 'Patches');
      remediateBtn.disabled = false;
    } else if (skipped > 0) {
      remediateBtn.textContent = 'Review ' + skipped + ' Manual ' + (skipped === 1 ? 'Diagnostic' : 'Diagnostics');
      remediateBtn.disabled = false;
    } else {
      remediateBtn.textContent = 'No Patches Staged';
      remediateBtn.disabled = true;
    }
  }

  function renderVerdictAndTelemetry(opts) {
    const stateName = opts.stateName || 'violations-detected';
    const isEmpty = stateName === 'empty';
    const policyFile = opts.activePolicyFile || 'storage_encryption.rego';
    const totalRepos = opts.totalRepos !== undefined ? opts.totalRepos : 0;
    const blockedRepos = opts.blockedRepos !== undefined ? opts.blockedRepos : 0;
    const totalRes = opts.totalRes !== undefined ? opts.totalRes : 0;
    const totalViolations = opts.totalViolations !== undefined ? opts.totalViolations : 0;
    const diags = Array.isArray(opts.diagnostics) ? opts.diagnostics : [];
    const patchCount = opts.patchCount !== undefined ? opts.patchCount : 0;
    const skippedCount = opts.skippedCount !== undefined ? opts.skippedCount : 0;

    const noPendingPatches = isEmpty || stateName === 'enforce-ready';
    updateVerdictRemediateButton(noPendingPatches ? 0 : patchCount, noPendingPatches ? 0 : skippedCount);

    const stamp = document.getElementById('verdict-stamp');
    const astPill = document.getElementById('verdict-ast-pill');
    const title = document.getElementById('verdict-title');
    const desc = document.getElementById('verdict-desc');
    const verdictUploadBtn = document.getElementById('btn-verdict-open-loader');

    if (verdictUploadBtn) {
      verdictUploadBtn.hidden = !isEmpty;
    }

    if (isEmpty) {
      if (stamp) {
        stamp.className = 'badge-stamp stamp-warn';
        stamp.textContent = '[IDLE] NO CORPUS LOADED';
      }
      if (astPill) astPill.textContent = 'AST & Schema Check: IDLE (0 Loaded)';
      if (title) {
        title.innerHTML = 'Workspace Ready: <em>0 of 0 repositories</em> loaded';
      }
      if (desc) {
        desc.textContent = 'No Terraform plan snapshots or Rego policies are currently loaded. Upload your own plan.json and .rego files from the browser, configure local workspace paths, or load the 3-cloud sample corpus.';
      }
      document.getElementById('metric-repos').textContent = '0 / 0';
      document.getElementById('metric-repos-sub').textContent = '0.0% corpus blast radius';
      document.getElementById('metric-violations').textContent = '0';
      document.getElementById('metric-violations-sub').textContent = '0 resources evaluated';
      document.getElementById('metric-schema').textContent = '0 Errors';
      document.getElementById('metric-schema-sub').textContent = '0 resource types verified';
      document.getElementById('metric-patches').textContent = '0 .patch';
      document.getElementById('metric-patches-sub').textContent = 'Upload .tf files for auto-fix';
      return;
    }

    if (stateName === 'fail-open-caught') {
      const firstLine = (diags[0] && diags[0].line) ? diags[0].line : 14;
      const firstAttr = (diags[0] && (diags[0].invalid_path || diags[0].attribute_path)) ? (diags[0].invalid_path || diags[0].attribute_path) : 'https_only_enabled';
      if (stamp) {
        stamp.className = 'badge-stamp stamp-blocked';
        stamp.textContent = '[FAIL-OPEN CAUGHT] SCHEMA TYPO AT LINE ' + firstLine;
      }
      if (astPill) astPill.textContent = 'AST & Schema Check: INVALID (' + diags.length + ' Error' + (diags.length === 1 ? '' : 's') + ')';
      if (title) {
        title.innerHTML = 'Silent Fail-Open Blocked: <em>' + escapeHtml(policyFile) + '</em> queries non-existent attribute <code>' + escapeHtml(firstAttr) + '</code>';
      }
      if (desc) {
        desc.textContent = 'Standard OPA evaluation returned 0 violations (false pass) because undefined schema paths evaluate to false. tf-sim verify halted promotion.';
      }
      document.getElementById('metric-repos').textContent = '0 / ' + totalRepos;
      document.getElementById('metric-repos-sub').textContent = 'False-pass prevented by AST check';
      document.getElementById('metric-violations').textContent = '0 (False)';
      document.getElementById('metric-schema').textContent = diags.length + ' Error' + (diags.length === 1 ? '' : 's');
      document.getElementById('metric-schema-sub').textContent = 'Undefined provider schema path';
      document.getElementById('metric-patches').textContent = patchCount + ' .patch';
    } else if (stateName === 'enforce-ready') {
      if (stamp) {
        stamp.className = 'badge-stamp stamp-pass';
        stamp.textContent = '[SAFE TO ENFORCE] ZERO BLAST RADIUS';
      }
      if (astPill) astPill.textContent = 'AST & Schema Check: VALID (0 Typos)';
      if (title) {
        title.innerHTML = 'Enforce Readiness: <em>0 of ' + totalRepos + ' repositories</em> blocked; safe to promote <span>' + escapeHtml(policyFile) + '</span> to CI/CD deny';
      }
      if (desc) {
        desc.textContent = 'Evaluation across ' + totalRepos + ' repository plan' + (totalRepos === 1 ? '' : 's') + ' (' + totalRes + ' resources) confirmed 0 policy violations.';
      }
      document.getElementById('metric-repos').textContent = '0 / ' + totalRepos;
      document.getElementById('metric-repos-sub').textContent = '100.0% corpus compliant';
      document.getElementById('metric-violations').textContent = '0';
      document.getElementById('metric-schema').textContent = '0 Errors';
      document.getElementById('metric-patches').textContent = '0 Pending';
    } else {
      const pct = totalRepos > 0 ? ((blockedRepos / totalRepos) * 100).toFixed(1) : '0.0';
      if (stamp) {
        stamp.className = 'badge-stamp stamp-blocked';
        stamp.textContent = '[BLOCKED] DO NOT FLIP TO DENY';
      }
      if (astPill) astPill.textContent = 'AST & Schema Check: VALID (0 Typos)';
      if (title) {
        title.innerHTML = 'Enforce Readiness: <em>' + blockedRepos + ' of ' + totalRepos + ' repositories</em> would fail CI/CD under <span>' + escapeHtml(policyFile) + '</span>';
      }
      if (desc) {
        desc.textContent = 'Historical backtest across ' + totalRepos + ' repository plan' + (totalRepos === 1 ? '' : 's') + ' surfaced ' + totalViolations + ' non-compliant resource' + (totalViolations === 1 ? '' : 's') + '.';
      }
      document.getElementById('metric-repos').textContent = blockedRepos + ' / ' + totalRepos;
      document.getElementById('metric-repos-sub').textContent = pct + '% corpus blast radius';
      document.getElementById('metric-violations').textContent = String(totalViolations);
      document.getElementById('metric-schema').textContent = '0 Errors';
      document.getElementById('metric-patches').textContent = patchCount + ' .patch';
    }

    const patchesSubEl = document.getElementById('metric-patches-sub');
    if (patchesSubEl) {
      patchesSubEl.textContent = skippedCount > 0
        ? (skippedCount + ' manual review required')
        : 'hclwrite comment-safe';
    }
  }

  function formatBrandRev(version) {
    const trimmed = typeof version === 'string' ? version.trim() : '';
    if (!trimmed) return 'OPA v1';
    const label = (trimmed === 'dev' || /^v/i.test(trimmed)) ? trimmed : 'v' + trimmed;
    return label + ' · OPA v1';
  }

  function renderFullWorkspaceFromAPI(ws) {
    if (!ws) return;
    const prevCustomUploaded = activeCustomUploaded;
    const isEmpty = Boolean(ws.empty_workspace) || ws.state === 'empty';
    const stateName = isEmpty ? 'empty' : (ws.state || 'violations-detected');

    const brandRevEl = document.getElementById('brand-rev');
    if (brandRevEl && typeof ws.version === 'string' && ws.version.trim()) {
      brandRevEl.textContent = formatBrandRev(ws.version);
    }

    root.setAttribute('data-state', stateName);
    statePills.forEach(function (b) {
      b.setAttribute('aria-pressed', b.getAttribute('data-set-state') === stateName ? 'true' : 'false');
    });

    activeWorkspaceEmpty = isEmpty;
    activeCustomUploaded = Boolean(ws.custom_uploaded);
    if (isEmpty || prevCustomUploaded !== activeCustomUploaded) {
      invalidateSchemaCache();
    }

    if (ws.active_policy !== undefined) activePolicyRelPath = ws.active_policy;
    if (ws.active_policy_name !== undefined) activePolicyFile = ws.active_policy_name;
    if (ws.corpus_dir !== undefined) activeCorpusDir = ws.corpus_dir;
    if (ws.schema_path !== undefined) activeSchemaPath = ws.schema_path;
    if (ws.repos_dir !== undefined) activeReposDir = ws.repos_dir;
    if (ws.allow_write !== undefined) workspaceAllowWrite = Boolean(ws.allow_write);
    if (Array.isArray(ws.available_policies)) {
      activeAvailablePolicies = ws.available_policies.slice();
    } else if (isEmpty) {
      activeAvailablePolicies = [];
    }

    if (ws.raw_policy_source && activePolicyFile) {
      policySources[activePolicyFile] = ws.raw_policy_source;
    }

    const bt = ws.backtest || {};
    const totalRepos = bt.total_repos_analyzed || 0;
    const blockedRepos = bt.blocked_plans_count || 0;
    const totalRes = bt.total_resources || 0;
    const totalViolations = bt.total_violations || 0;
    const diags = (ws.verification && ws.verification.diagnostics) ? ws.verification.diagnostics : [];
    activeDiagnostics = diags;
    const patches = Array.isArray(ws.patches) ? ws.patches : [];
    liveSkipped = (!isEmpty && Array.isArray(ws.skipped)) ? ws.skipped : [];
    const rows = Array.isArray(ws.snapshot_rows) ? ws.snapshot_rows : [];

    // Update top bar pills
    const corpusPill = document.getElementById('corpus-pill');
    const schemaPill = document.getElementById('schema-pill');
    const polPill = document.getElementById('active-policy-pill');
    const evalEl = document.getElementById('verdict-eval-time');

    if (corpusPill) {
      if (isEmpty) {
        corpusPill.textContent = 'No plans loaded (0 repos · 0 resources)';
      } else {
        const prefix = ws.custom_uploaded ? 'uploaded/' + (ws.corpus_dir || 'plans') : (ws.corpus_dir || 'testdata/plans');
        corpusPill.textContent = prefix + ' (' + totalRepos + ' repo' + (totalRepos === 1 ? '' : 's') + ' · ' + totalRes + ' resource' + (totalRes === 1 ? '' : 's') + ')';
      }
      corpusPill.title = corpusPill.textContent;
    }
    if (schemaPill) {
      schemaPill.textContent = isEmpty ? 'None loaded' : (ws.schema_path || 'multicloud_schema.json');
      schemaPill.title = schemaPill.textContent;
    }
    if (polPill) {
      polPill.textContent = isEmpty ? 'No policy loaded' : (ws.active_policy_name || 'storage_encryption.rego');
      polPill.title = polPill.textContent;
    }
    if (evalEl && ws.eval_duration_ms !== undefined) {
      evalEl.textContent = 'Eval: ' + ws.eval_duration_ms + 'ms · ' + (ws.workers || 8) + ' Workers';
    }

    // Update Verdict Banner & Telemetry
    renderVerdictAndTelemetry({
      stateName: stateName,
      activePolicyFile: activePolicyFile,
      totalRepos: totalRepos,
      blockedRepos: blockedRepos,
      totalRes: totalRes,
      totalViolations: totalViolations,
      diagnostics: diags,
      patchCount: patches.length,
      skippedCount: liveSkipped.length
    });

    // Update Stage A Table & Provider Strip
    updateProviderFilterCountsAndStrip(rows, stateName, isEmpty);
    renderSnapshotRowsTable(rows, stateName, isEmpty);

    // Update Stage B Policy Picker, Policy Source, Schema Explorer & Fixture Assertions
    renderPolicyPicker(activeAvailablePolicies, activePolicyFile, isEmpty);
    renderPolicySourceLines(
      isEmpty ? 'No policy loaded' : activePolicyFile,
      isEmpty ? '' : (ws.raw_policy_source || policySources[activePolicyFile] || null),
      diags
    );
    renderFixtureAssertions(diags);

    if (!isEmpty && ws.schemas && typeof ws.schemas === 'object' && Object.keys(ws.schemas).length > 0 && activeSchemaPath) {
      schemaCacheByPath[activeSchemaPath] = ws.schemas;
    }

    if (root.getAttribute('data-view') === 'verify') {
      ensureSchemasLoadedForStageB();
    } else if (isEmpty) {
      renderSchemaExplorer(null, diags);
    } else if (activeSchemaPath && Object.prototype.hasOwnProperty.call(schemaCacheByPath, activeSchemaPath)) {
      renderSchemaExplorer(schemaCacheByPath[activeSchemaPath], diags);
    } else {
      updateSchemaSubtitleAndHeading();
    }

    // Map each patch_key (and repo_name) to its workspace-relative plan source_path
    patchPlanPaths = {};
    rows.forEach(function (r) {
      const src = r && r.source_path ? String(r.source_path).replace(/\\/g, '/') : '';
      if (!src) return;
      if (r.patch_key) {
        patchPlanPaths[r.patch_key] = src;
      }
      if (r.repo_name && !patchPlanPaths[r.repo_name]) {
        patchPlanPaths[r.repo_name] = src;
      }
    });

    // Update Stage C Patches
    livePatches = {};
    patches.forEach(function (p) {
      const key = p.key || p.repo_name || 'patch';
      const fp = (p.file_path || '').replace(/\\/g, '/');
      let attrStr = 'remediation attribute';
      if (p.remediation && Array.isArray(p.remediation.attribute_path)) {
        attrStr = JSON.stringify(p.remediation.attribute_path) + ' = ' + JSON.stringify(p.remediation.suggested_value);
      }
      const diffLines = parseUnifiedDiffLines(p.unified_diff) || [
        ['1', p.patched_hcl || '# Patched HCL', 'line-add']
      ];
      livePatches[key] = {
        title: 'Unified Git Diff · ' + fp,
        filePath: fp,
        planPath: patchPlanPaths[key] || (p.repo_name && patchPlanPaths[p.repo_name]) || (fallbackPatches[key] ? fallbackPatches[key].planPath : ''),
        addr: p.resource_address || '',
        attr: attrStr,
        rawPatch: p.unified_diff || '',
        lines: diffLines
      };
    });

    // Rebuild Stage C patch selector buttons if custom patches exist
    const patchSelectorGroup = document.querySelector('[aria-label="Select Repository Patch"]');
    if (patchSelectorGroup) {
      const patchKeys = Object.keys(livePatches);
      if (patchKeys.length > 0) {
        patchSelectorGroup.innerHTML =
          '<span class="kv-label">Repository Target:</span>' +
          patchKeys.map(function (k, idx) {
            const p = livePatches[k];
            return '<button type="button" class="deep-link-btn" data-select-patch="' + escapeHtml(k) + '" aria-pressed="' + (idx === 0 ? 'true' : 'false') + '">' + escapeHtml(k) + ' (' + escapeHtml(p.addr || 'main.tf') + ')</button>';
          }).join('');
        bindPatchSelectButtons();
      } else {
        patchSelectorGroup.innerHTML = '<span class="kv-label">Repository Target: None Staged</span>';
      }
    }

    hideFeedbackBanner(document.getElementById('stage-c-error-banner'));
    hideFeedbackBanner(document.getElementById('stage-c-status-banner'));
    renderSkippedDiagnosticsPanel();
    renderPatch(activePatchKey);
    updateStageCApplyControls();
    updateCliPreview(root.getAttribute('data-view') || 'backtest');
  }

  function applyDomState(stateName, telemetryOverride) {
    root.setAttribute('data-state', stateName);
    statePills.forEach(function (b) {
      b.setAttribute('aria-pressed', b.getAttribute('data-set-state') === stateName ? 'true' : 'false');
    });

    if (stateName === 'empty') {
      renderFullWorkspaceFromAPI({
        state: 'empty',
        empty_workspace: true,
        active_policy_name: 'No policy loaded',
        backtest: { total_repos_analyzed: 0, blocked_plans_count: 0, total_resources: 0, total_violations: 0 },
        snapshot_rows: [],
        patches: [],
        skipped: []
      });
      return;
    }

    liveSkipped = [];
    renderSkippedDiagnosticsPanel();

    const override = telemetryOverride || {};
    const polPill = document.getElementById('active-policy-pill');
    const isFailOpen = stateName === 'fail-open-caught';
    const isEnforceReady = stateName === 'enforce-ready';

    activePolicyFile = isFailOpen ? 'broken_fail_open.rego' : 'storage_encryption.rego';
    if (polPill) {
      polPill.textContent = activePolicyFile;
      polPill.title = activePolicyFile;
    }

    const totalRepos = override.totalRepos !== undefined ? override.totalRepos : 3;
    const blockedRepos = override.blockedRepos !== undefined ? override.blockedRepos : (isEnforceReady || isFailOpen ? 0 : 3);
    const totalRes = override.totalRes !== undefined ? override.totalRes : 6;
    const totalViolations = override.totalViolations !== undefined ? override.totalViolations : (isEnforceReady || isFailOpen ? 0 : 3);
    const patchCount = override.patchCount !== undefined ? override.patchCount : (isEnforceReady || isFailOpen ? 0 : 3);
    const skippedCount = override.skippedCount !== undefined ? override.skippedCount : 0;

    let diagnostics = [];
    if (isFailOpen) {
      if (Array.isArray(override.diagnostics) && override.diagnostics.length > 0) {
        diagnostics = override.diagnostics;
      } else {
        const diagCount = override.diagCount || 2;
        diagnostics = Array.from({ length: diagCount }, function () { return {}; });
      }
    }

    renderVerdictAndTelemetry({
      stateName: stateName,
      activePolicyFile: activePolicyFile,
      totalRepos: totalRepos,
      blockedRepos: blockedRepos,
      totalRes: totalRes,
      totalViolations: totalViolations,
      diagnostics: diagnostics,
      patchCount: patchCount,
      skippedCount: skippedCount
    });

    if (isFailOpen) {
      renderPolicySourceLines(
        'broken_fail_open.rego',
        policySources['broken_fail_open.rego'] || null,
        telemetryOverride && telemetryOverride.diagnostics
      );
    } else {
      renderPolicySourceLines('storage_encryption.rego', policySources['storage_encryption.rego'] || null, []);
    }
    updateStageCApplyControls();
    updateCliPreview(root.getAttribute('data-view') || 'backtest');
  }

  async function syncFromServerState(stateName) {
    try {
      const res = await fetch('/api/workspace/configure', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ state: stateName })
      });
      if (res.ok) {
        const ws = await res.json();
        renderFullWorkspaceFromAPI(ws);
        return ws;
      }
    } catch (_err) {
      // Offline or standalone HTML mode: fall back to deterministic in-memory state.
    }
    applyDomState(stateName);
    return null;
  }

  async function loadInitialWorkspace() {
    try {
      const wsRes = await fetch('/api/workspace');
      if (wsRes.ok) {
        const ws = await wsRes.json();
        renderFullWorkspaceFromAPI(ws);
        return;
      }
    } catch (_err) {
      // Offline fallback
    }
    renderPatch(activePatchKey);
    applyDomState(root.getAttribute('data-state') || 'violations-detected');
  }

  // Stage navigation tabs
  stageTabs.forEach(function (btn, index) {
    btn.addEventListener('click', function () {
      setView(btn.getAttribute('data-set-view'));
    });
    btn.addEventListener('keydown', function (ev) {
      if (ev.altKey || ev.ctrlKey || ev.metaKey) return;
      let nextIndex = -1;
      if (ev.key === 'ArrowRight') {
        nextIndex = (index + 1) % stageTabs.length;
      } else if (ev.key === 'ArrowLeft') {
        nextIndex = (index - 1 + stageTabs.length) % stageTabs.length;
      } else if (ev.key === 'Home') {
        nextIndex = 0;
      } else if (ev.key === 'End') {
        nextIndex = stageTabs.length - 1;
      }
      if (nextIndex !== -1) {
        ev.preventDefault();
        const targetTab = stageTabs[nextIndex];
        setView(targetTab.getAttribute('data-set-view'), { focusTarget: 'tab' });
      }
    });
  });

  // State switcher pills
  statePills.forEach(function (btn) {
    btn.addEventListener('click', function () {
      const targetState = btn.getAttribute('data-set-state');
      syncFromServerState(targetState);
    });
  });

  // Goto view buttons
  document.querySelectorAll('[data-goto-view]').forEach(function (btn) {
    btn.addEventListener('click', function (ev) {
      ev.stopPropagation();
      setView(btn.getAttribute('data-goto-view'), { focusTarget: 'panel-heading' });
    });
  });

  bindDynamicTableActions();
  bindPatchSelectButtons();

  // Provider filter buttons in Stage A
  filterBtns.forEach(function (btn) {
    btn.addEventListener('click', function () {
      applyProviderFilter(btn.getAttribute('data-filter-provider'), { announce: true });
    });
  });

  // Workspace File Loader & Upload Drawer controls
  const closeLoaderBtn = document.getElementById('btn-close-loader');
  if (closeLoaderBtn) {
    closeLoaderBtn.addEventListener('click', function () {
      setLoaderDrawerOpen(false);
    });
  }

  document.addEventListener('click', function (ev) {
    const trigger = ev.target && ev.target.closest ? ev.target.closest('[data-open-loader]') : null;
    if (!trigger) return;
    ev.preventDefault();
    const mode = trigger.getAttribute('data-open-loader');
    if (mode === 'open') {
      setLoaderDrawerOpen(true, trigger);
    } else if (mode === 'close') {
      setLoaderDrawerOpen(false);
    } else {
      setLoaderDrawerOpen(undefined, trigger);
    }
  });

  document.addEventListener('keydown', function (ev) {
    if (ev.key !== 'Escape') return;
    const loaderDrawer = document.getElementById('workspace-loader-drawer');
    if (loaderDrawer && !loaderDrawer.hidden) {
      ev.preventDefault();
      setLoaderDrawerOpen(false);
    }
  });

  function readFileAsText(file) {
    return new Promise(function (resolve, reject) {
      const reader = new FileReader();
      reader.onload = function () {
        resolve({ name: file.name, content: String(reader.result || '') });
      };
      reader.onerror = function () {
        reject(new Error('Failed to read file ' + file.name));
      };
      reader.readAsText(file);
    });
  }

  const submitUploadBtn = document.getElementById('btn-submit-upload');
  const uploadStatusEl = document.getElementById('upload-status-msg');
  const uploadPlanInput = document.getElementById('upload-plan-files');
  const uploadPolicyInput = document.getElementById('upload-policy-file');
  const uploadErrorInputs = [uploadPlanInput, uploadPolicyInput];

  uploadErrorInputs.forEach(function (input) {
    if (!input) return;
    input.addEventListener('change', function () {
      if (input.getAttribute('aria-invalid') === 'true' || (uploadStatusEl && uploadStatusEl.classList.contains('status-msg-error'))) {
        clearFieldError(uploadErrorInputs, uploadStatusEl, 'Ready for local browser file selection');
      }
    });
  });

  if (submitUploadBtn) {
    submitUploadBtn.addEventListener('click', async function () {
      const statusEl = uploadStatusEl;
      const planInput = uploadPlanInput;
      const policyInput = uploadPolicyInput;
      const schemaInput = document.getElementById('upload-schema-file');
      const builtinSchemaChk = document.getElementById('upload-use-builtin-schema');
      const tfInput = document.getElementById('upload-tf-files');

      clearFieldError(uploadErrorInputs, statusEl);
      submitUploadBtn.disabled = true;
      submitUploadBtn.setAttribute('aria-busy', 'true');

      try {
        if (statusEl) statusEl.textContent = 'Reading selected files...';
        const planFiles = [];
        if (planInput && planInput.files) {
          for (let i = 0; i < planInput.files.length; i++) {
            planFiles.push(await readFileAsText(planInput.files[i]));
          }
        }
        let policyFile = null;
        if (policyInput && policyInput.files && policyInput.files.length > 0) {
          policyFile = await readFileAsText(policyInput.files[0]);
        }
        let schemaFile = null;
        if (schemaInput && schemaInput.files && schemaInput.files.length > 0) {
          schemaFile = await readFileAsText(schemaInput.files[0]);
        }
        const tfFiles = [];
        if (tfInput && tfInput.files) {
          for (let i = 0; i < tfInput.files.length; i++) {
            tfFiles.push(await readFileAsText(tfInput.files[i]));
          }
        }

        if (planFiles.length === 0 && !policyFile) {
          setFieldError(uploadErrorInputs, statusEl, 'Select at least one plan.json file or .rego policy file first.');
          return;
        }

        const uploadingMsg = 'Uploading & evaluating in local sandbox...';
        if (statusEl) statusEl.textContent = uploadingMsg;
        announceStatus(uploadingMsg, 'polite');
        const data = await requestJSON('/api/workspace/upload', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            plan_files: planFiles,
            policy_file: policyFile,
            schema_file: schemaFile,
            use_builtin_schema: schemaFile ? false : (builtinSchemaChk ? builtinSchemaChk.checked : true),
            tf_files: tfFiles
          })
        });
        const successMsg = 'Loaded ' + planFiles.length + ' plan(s) into local sandbox.';
        if (statusEl) {
          statusEl.textContent = successMsg;
        }
        announceStatus(successMsg, 'polite');
        invalidateSchemaCache();
        renderFullWorkspaceFromAPI(data);
        setLoaderDrawerOpen(false);
      } catch (err) {
        setFieldError(uploadErrorInputs, statusEl, 'Upload failed: ' + formatRequestError(err));
      } finally {
        submitUploadBtn.disabled = false;
        submitUploadBtn.removeAttribute('aria-busy');
      }
    });
  }

  const applyPathsBtn = document.getElementById('btn-apply-paths');
  const pathStatusEl = document.getElementById('cfg-paths-status-msg');
  const pathErrorBanner = document.getElementById('cfg-paths-error-banner');
  const cfgCorpusInput = document.getElementById('cfg-corpus-dir');
  const cfgPolicyInput = document.getElementById('cfg-policy-path');
  const cfgSchemaInput = document.getElementById('cfg-schema-path');
  const cfgReposInput = document.getElementById('cfg-repos-dir');
  const pathInputs = [cfgCorpusInput, cfgPolicyInput, cfgSchemaInput, cfgReposInput];

  pathInputs.forEach(function (input) {
    if (!input) return;
    input.addEventListener('input', function () {
      if (
        input.getAttribute('aria-invalid') === 'true' ||
        (pathStatusEl && pathStatusEl.classList.contains('status-msg-error')) ||
        (pathErrorBanner && !pathErrorBanner.hidden)
      ) {
        hideFeedbackBanner(pathErrorBanner);
        pathInputs.forEach(function (field) {
          if (field) removeDescribedBy(field, 'cfg-paths-error-banner');
        });
        if (pathStatusEl) pathStatusEl.hidden = false;
        clearFieldError(pathInputs, pathStatusEl, 'Ready to load workspace paths');
      }
    });
  });

  if (applyPathsBtn) {
    applyPathsBtn.addEventListener('click', async function () {
      const corpusVal = (cfgCorpusInput || {}).value || '';
      const policyVal = (cfgPolicyInput || {}).value || '';
      const schemaVal = (cfgSchemaInput || {}).value || '';
      const reposVal = (cfgReposInput || {}).value || '';

      hideFeedbackBanner(pathErrorBanner);
      pathInputs.forEach(function (field) {
        if (field) removeDescribedBy(field, 'cfg-paths-error-banner');
      });
      if (pathStatusEl) pathStatusEl.hidden = false;
      clearFieldError(pathInputs, pathStatusEl, 'Loading workspace paths...');
      applyPathsBtn.disabled = true;
      applyPathsBtn.setAttribute('aria-busy', 'true');

      try {
        const payload = await requestJSON('/api/workspace/configure', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            mode: 'paths',
            corpus_dir: corpusVal,
            policy_path: policyVal,
            schema_path: schemaVal,
            repos_dir: reposVal
          })
        });
        if (pathStatusEl) {
          pathStatusEl.hidden = false;
          pathStatusEl.textContent = 'Workspace paths loaded.';
        }
        announceStatus('Workspace paths loaded. ' + getVerdictAnnouncement(payload), 'polite');
        invalidateSchemaCache();
        renderFullWorkspaceFromAPI(payload);
        setLoaderDrawerOpen(false);
      } catch (err) {
        const errMsg = formatRequestError(err);
        setFieldError(pathInputs, pathStatusEl, 'Workspace path error: ' + errMsg);
        if (pathStatusEl) pathStatusEl.hidden = true;
        pathInputs.forEach(function (field) {
          if (field) addDescribedBy(field, 'cfg-paths-error-banner');
        });
        showFeedbackBanner(
          pathErrorBanner,
          'error',
          'Workspace Path Error:',
          ensureSentence(errMsg) + ' Edit the path above and retry.',
          {
            id: 'btn-retry-apply-paths',
            label: 'Retry Loading Paths',
            onClick: function () {
              applyPathsBtn.click();
            }
          }
        );
      } finally {
        applyPathsBtn.disabled = false;
        applyPathsBtn.removeAttribute('aria-busy');
      }
    });
  }

  const loadDemoBtn = document.getElementById('btn-load-demo-corpus');
  if (loadDemoBtn) {
    loadDemoBtn.addEventListener('click', async function () {
      invalidateSchemaCache();
      await syncFromServerState('violations-detected');
      setLoaderDrawerOpen(false);
    });
  }

  const clearWorkspaceBtn = document.getElementById('btn-clear-workspace');
  if (clearWorkspaceBtn) {
    clearWorkspaceBtn.addEventListener('click', async function () {
      invalidateSchemaCache();
      await syncFromServerState('empty');
      setLoaderDrawerOpen(false);
    });
  }

  // Stage B Live Rego Editor toggle & live verify
  const toggleEditorBtn = document.getElementById('btn-toggle-editor');
  const editorWrap = document.getElementById('rego-editor-wrap');
  const verifyLiveBtn = document.getElementById('btn-verify-live');
  const resetEditorBtn = document.getElementById('btn-reset-editor');
  const liveTextarea = document.getElementById('rego-live-textarea');
  const regoEditorErrorEl = document.getElementById('rego-editor-error');
  const regoEditorStatusEl = document.getElementById('rego-editor-status');

  if (liveTextarea) {
    liveTextarea.addEventListener('input', function () {
      if (liveTextarea.getAttribute('aria-invalid') === 'true' || (regoEditorErrorEl && !regoEditorErrorEl.hidden)) {
        liveTextarea.removeAttribute('aria-invalid');
        removeDescribedBy(liveTextarea, 'rego-editor-error');
        hideFeedbackBanner(regoEditorErrorEl);
      }
    });
  }

  if (toggleEditorBtn && editorWrap) {
    toggleEditorBtn.addEventListener('click', function () {
      const nextHidden = !editorWrap.hidden;
      editorWrap.hidden = nextHidden;
      toggleEditorBtn.setAttribute('aria-expanded', nextHidden ? 'false' : 'true');
      if (!nextHidden && liveTextarea) {
        if (!liveTextarea.value) {
          liveTextarea.value = policySources[activePolicyFile] || '';
        }
        if (typeof liveTextarea.focus === 'function') {
          liveTextarea.focus();
        }
      }
    });
  }

  if (verifyLiveBtn && liveTextarea) {
    verifyLiveBtn.addEventListener('click', async function () {
      const content = liveTextarea.value;
      hideFeedbackBanner(regoEditorErrorEl);
      hideFeedbackBanner(regoEditorStatusEl);
      liveTextarea.removeAttribute('aria-invalid');
      removeDescribedBy(liveTextarea, 'rego-editor-error');
      verifyLiveBtn.disabled = true;
      verifyLiveBtn.setAttribute('aria-busy', 'true');
      try {
        const data = await requestJSON('/api/backtest', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            policy_path: activePolicyRelPath || ('testdata/policies/' + activePolicyFile),
            policy_content: content
          })
        });
        const diags = data.diagnostics || [];
        activeDiagnostics = diags;
        renderFixtureAssertions(diags);
        if (activeSchemaPath && Object.prototype.hasOwnProperty.call(schemaCacheByPath, activeSchemaPath)) {
          renderSchemaExplorer(schemaCacheByPath[activeSchemaPath], diags);
        }
        if (diags.length > 0) {
          renderPolicySourceLines(activePolicyFile, content, diags, { announce: false });
          applyDomState('fail-open-caught', { diagCount: diags.length, diagnostics: diags });
          showFeedbackBanner(
            regoEditorStatusEl,
            'info',
            'Schema check complete:',
            diags.length + ' undefined schema attribute' + (diags.length === 1 ? '' : 's') + ' detected. Review diagnostics above.'
          );
        } else if (data.blocked_plans_count === 0) {
          renderPolicySourceLines(activePolicyFile, content, diags, { announce: false });
          applyDomState('enforce-ready');
          showFeedbackBanner(
            regoEditorStatusEl,
            'success',
            'Live verification complete:',
            '0 repositories blocked across corpus (safe to enforce).'
          );
          announceStatus('Live verification complete: 0 repositories blocked, safe to enforce.', 'polite');
        } else {
          const totalRepos = data.total_repos_analyzed || 3;
          renderPolicySourceLines(activePolicyFile, content, diags, { announce: false });
          applyDomState('violations-detected', {
            totalRepos: totalRepos,
            blockedRepos: data.blocked_plans_count,
            totalViolations: data.total_violations
          });
          const summaryMsg =
            data.blocked_plans_count +
            ' of ' +
            totalRepos +
            ' repositories blocked with ' +
            data.total_violations +
            ' violation' +
            (data.total_violations === 1 ? '' : 's') +
            '.';
          showFeedbackBanner(regoEditorStatusEl, 'info', 'Live verification complete:', summaryMsg);
          announceStatus('Live verification complete: ' + summaryMsg, 'polite');
        }
      } catch (err) {
        const errMsg = formatRequestError(err);
        liveTextarea.setAttribute('aria-invalid', 'true');
        addDescribedBy(liveTextarea, 'rego-editor-error');
        showFeedbackBanner(
          regoEditorErrorEl,
          'error',
          'Live Verification Failed:',
          ensureSentence(errMsg) + ' Previous AST status preserved.',
          {
            id: 'btn-retry-verify-live',
            label: 'Retry Verification',
            onClick: function () {
              verifyLiveBtn.click();
            }
          }
        );
        announceStatus('Live verification failed: ' + errMsg, 'assertive');
      } finally {
        verifyLiveBtn.disabled = false;
        verifyLiveBtn.removeAttribute('aria-busy');
      }
    });
  }

  if (resetEditorBtn && liveTextarea) {
    resetEditorBtn.addEventListener('click', function () {
      const orig = policySources[activePolicyFile] || '';
      liveTextarea.value = orig;
      liveTextarea.removeAttribute('aria-invalid');
      removeDescribedBy(liveTextarea, 'rego-editor-error');
      hideFeedbackBanner(regoEditorErrorEl);
      hideFeedbackBanner(regoEditorStatusEl);
      selectAndVerifyPolicy(activePolicyFile);
    });
  }

  // Stage C Apply Patch buttons (selected repository vs. all repositories)
  const applyPatchBtn = document.getElementById('btn-apply-patch');
  const applyAllPatchesBtn = document.getElementById('btn-apply-all-patches');
  const stageCErrorBanner = document.getElementById('stage-c-error-banner');
  const stageCStatusBanner = document.getElementById('stage-c-status-banner');

  async function runStageCApply(scope, triggerBtn) {
    const targetRepo = scope === 'all' ? 'all' : activePatchKey;
    if (scope !== 'all' && !targetRepo) {
      showFeedbackBanner(
        stageCErrorBanner,
        'error',
        'No Patch Selected:',
        'Select a staged repository patch before applying.'
      );
      announceStatus('Select a staged repository patch before applying.', 'assertive');
      return;
    }

    hideFeedbackBanner(stageCErrorBanner);
    hideFeedbackBanner(stageCStatusBanner);
    stageCApplyInFlight = true;
    updateStageCApplyControls();
    if (triggerBtn) triggerBtn.setAttribute('aria-busy', 'true');

    try {
      const ws = await requestJSON('/api/apply', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ repo: targetRepo, write: Boolean(workspaceAllowWrite) })
      });
      renderFullWorkspaceFromAPI(ws);
      const appliedCount = typeof ws.applied_count === 'number' ? ws.applied_count : 0;
      const scopeLabel = targetRepo === 'all' ? 'all repositories' : targetRepo;
      const modeLabel = ws.written_to_disk
        ? 'written to disk (--write)'
        : 'in-memory sandbox (no disk files modified)';
      const summaryText =
        'Applied ' +
        appliedCount +
        ' patch' +
        (appliedCount === 1 ? '' : 'es') +
        ' for ' +
        scopeLabel +
        ' (' +
        modeLabel +
        ').';
      showFeedbackBanner(
        stageCStatusBanner,
        'success',
        'Remediation Complete:',
        summaryText,
        {
          id: 'btn-stage-c-goto-backtest',
          label: 'View Updated Stage A Matrix →',
          onClick: function () {
            setView('backtest', { focusTarget: 'panel-heading' });
          }
        }
      );
      announceStatus(summaryText + ' ' + getVerdictAnnouncement(ws), 'polite');
    } catch (err) {
      const errMsg = formatRequestError(err);
      showFeedbackBanner(
        stageCErrorBanner,
        'error',
        'Remediation Failed:',
        errMsg,
        {
          id: 'btn-retry-stage-c-apply',
          label: 'Retry',
          onClick: function () {
            runStageCApply(scope, triggerBtn);
          }
        }
      );
      announceStatus('Remediation failed: ' + errMsg, 'assertive');
    } finally {
      stageCApplyInFlight = false;
      if (triggerBtn) triggerBtn.removeAttribute('aria-busy');
      updateStageCApplyControls();
    }
  }

  if (applyPatchBtn) {
    applyPatchBtn.addEventListener('click', function () {
      runStageCApply('selected', applyPatchBtn);
    });
  }

  if (applyAllPatchesBtn) {
    applyAllPatchesBtn.addEventListener('click', function () {
      runStageCApply('all', applyAllPatchesBtn);
    });
  }

  // Stage C Export .patch File button
  const exportPatchBtn = document.getElementById('btn-export-patch');
  if (exportPatchBtn) {
    exportPatchBtn.addEventListener('click', function () {
      const p = livePatches[activePatchKey] || fallbackPatches['data-azure'];
      const patchText = p.rawPatch || p.lines.map(function (l) { return l[1]; }).join('\n') + '\n';
      const blob = new Blob([patchText], { type: 'text/x-diff;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = (activePatchKey || 'terraform') + '-remediation.patch';
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    });
  }

  // Verdict CTA Run Full Corpus Simulation button
  const runSimBtn = document.getElementById('btn-run-sim');
  if (runSimBtn) {
    runSimBtn.addEventListener('click', async function () {
      const cur = root.getAttribute('data-state') || 'violations-detected';
      runSimBtn.setAttribute('aria-busy', 'true');
      try {
        const ws = await syncFromServerState(cur === 'empty' ? 'violations-detected' : cur);
        if (!ws || ws.state !== 'fail-open-caught') {
          announceStatus('Simulation complete. ' + getVerdictAnnouncement(ws), 'polite');
        }
      } finally {
        runSimBtn.removeAttribute('aria-busy');
      }
    });
  }

  // CLI Equivalent Copy button
  const copyCliBtn = document.getElementById('btn-copy-cli');
  let copyCliTimer = null;

  async function copyTextToClipboard(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch (_err) {
        // Fall back to temporary textarea when clipboard API is blocked (e.g. non-HTTPS contexts).
      }
    }
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.left = '-9999px';
    ta.style.top = '0';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    if (typeof ta.setSelectionRange === 'function') {
      ta.setSelectionRange(0, text.length);
    }
    let copied = false;
    try {
      copied = document.execCommand('copy');
    } catch (_err) {
      copied = false;
    }
    document.body.removeChild(ta);
    return copied;
  }

  if (copyCliBtn) {
    copyCliBtn.addEventListener('click', async function () {
      const cliEl = document.getElementById('cli-cmd-preview');
      const text = cliEl ? (cliEl.textContent || '').trim() : '';
      if (!text) return;
      const copied = await copyTextToClipboard(text);
      if (copyCliTimer) {
        clearTimeout(copyCliTimer);
      }
      if (copied) {
        copyCliBtn.textContent = 'Copied';
        copyCliBtn.setAttribute('data-copied', 'true');
        announceStatus('CLI command copied to clipboard.', 'polite');
      } else {
        copyCliBtn.textContent = 'Copy failed';
        copyCliBtn.removeAttribute('data-copied');
        announceStatus('Unable to copy CLI command to clipboard.', 'assertive');
      }
      copyCliTimer = setTimeout(function () {
        copyCliBtn.textContent = 'Copy';
        copyCliBtn.removeAttribute('data-copied');
        copyCliTimer = null;
      }, 1800);
    });
  }

  loadInitialWorkspace();
})();
