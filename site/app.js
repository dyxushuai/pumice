(function () {
  "use strict";

  var STAGE_STEPS = {
    push: {
      copy: [
        'pumice remote add home --url https://kvm-box:8443 --token "$PUMICE_OP_TOKEN" --use',
        'pumice workspace push --profile home --branch feat/base ./my-repo',
        'pumice token mint --sandbox sb-01 --branch feat/fix --ttl 1h'
      ].join("\n"),
      lines: [
        { cls: "t-cmd", text: '$ pumice remote add home --url https://kvm-box:8443 --token "$PUMICE_OP_TOKEN" --use' },
        { cls: "t-muted", text: 'Added remote profile "home" (https://kvm-box:8443, default=true)' },
        { cls: "", text: "" },
        { cls: "t-cmd", text: "$ pumice workspace push --profile home --branch feat/base ./my-repo" },
        { cls: "t-muted", text: "Scanned 142 files (ignored .git/), 18 missing blobs (412 KiB)" },
        { cls: "t-ok", text: "Committed branch feat/base -> c8a41f9e (tree 7b09d2c1)" },
        { cls: "", text: "" },
        { cls: "t-cmd", text: "$ pumice token mint --sandbox sb-01 --branch feat/fix --ttl 1h" },
        { cls: "t-muted", text: "Scope: sandbox=sb-01 branch=feat/fix ttl=3600s (7 zero-host-path MCP tools)" },
        { cls: "t-ok", text: "PUMICE_AGENT_TOKEN=pm_ag_9f3c...71a4" }
      ]
    },
    run: {
      copy: 'pumice mcp --remote-url https://kvm-box:8443 --token "$PUMICE_AGENT_TOKEN"',
      lines: [
        { cls: "t-cmd", text: '$ pumice mcp --remote-url https://kvm-box:8443 --token "$PUMICE_AGENT_TOKEN"' },
        { cls: "t-muted", text: "MCP stdio bridge ready (7 tools, sandbox=sb-01, branch=feat/fix)" },
        { cls: "", text: "" },
        { cls: "t-cmd", text: '> tool: sandbox_exec { "argv": ["sh", "-c", "rm -rf /tmp/* && env | grep OPENAI"] }' },
        { cls: "t-muted", text: "OPENAI_API_KEY=__PUMICE_SECRET_1__" },
        { cls: "t-muted", text: "exit_code=0 (real token stays in host pumice-proxy; guest RAM dirtied)" },
        { cls: "", text: "" },
        { cls: "t-cmd", text: '> tool: sandbox_exec { "argv": ["pytest", "-q"] }' },
        { cls: "t-err", text: "FAILED tests/test_parser.py::test_escape - AssertionError" },
        { cls: "t-err", text: "exit_code=1" }
      ]
    },
    rollback: {
      copy: "pumice sandbox rollback sb-01",
      lines: [
        { cls: "t-cmd", text: "$ pumice sandbox rollback sb-01" },
        { cls: "t-ok", text: "Rolled back sb-01 to checkpoint cp-c0-alpine in 0.8 ms (5,840 dirty pages dropped)" },
        { cls: "t-muted", text: "VirtioConsole epoch advanced (0 -> 1); guest agent ready without VM reboot" },
        { cls: "", text: "" },
        { cls: "t-cmd", text: '> tool: sandbox_exec { "argv": ["ls", "-la", "/tmp"] }' },
        { cls: "t-ok", text: "Clean baseline rootfs and /tmp state restored; exit_code=0" }
      ]
    },
    pull: {
      copy: "pumice workspace pull --profile home --base feat/base --branch feat/fix ./my-repo --dry-run",
      lines: [
        { cls: "t-cmd", text: "$ pumice workspace pull --profile home --base feat/base --branch feat/fix ./my-repo --dry-run" },
        { cls: "t-muted", text: "Remote pull [DRY-RUN] feat/fix (7b09d2c1 -> 4e12a0b3) into ./my-repo: +1 -0 ~1" },
        { cls: "", text: "" },
        { cls: "t-warn", text: "SECURITY WARNING: 1 high-risk host auto-execution path(s) touched:" },
        { cls: "t-warn", text: "  [HIGH-RISK] .vscode/tasks.json: VS Code configuration (.vscode/**) can trigger automatic tasks or extensions" },
        { cls: "t-muted", text: "  (blocked on pull unless inspected and re-run with --allow-high-risk)" },
        { cls: "", text: "" },
        { cls: "t-err", text: "  [BLOCKED] .git/hooks/post-checkout: merge-back into .git or .git/** is unconditionally forbidden" },
        { cls: "t-ok", text: "  [DIFF] src/parser.rs (+18 -4)" }
      ]
    }
  };

  var MCP_CLIENTS = {
    "claude-code": {
      copy: [
        'pumice remote add home --url https://kvm-box:8443 --token "$PUMICE_OP_TOKEN" --use',
        "pumice token mint --sandbox sb-01 --branch feat/fix --ttl 1h",
        "pumice mcp config --client claude-code",
        'pumice mcp --remote-url https://kvm-box:8443 --token "$PUMICE_AGENT_TOKEN"'
      ].join("\n"),
      lines: [
        { cls: "t-muted", text: "# 1. Register your Linux /dev/kvm host and mint a scoped agent token" },
        { cls: "t-cmd", text: 'pumice remote add home --url https://kvm-box:8443 --token "$PUMICE_OP_TOKEN" --use' },
        { cls: "t-cmd", text: "pumice token mint --sandbox sb-01 --branch feat/fix --ttl 1h" },
        { cls: "", text: "" },
        { cls: "t-muted", text: "# 2. Generate Claude Code MCP config (~/.claude.json / .mcp.json)" },
        { cls: "t-cmd", text: "pumice mcp config --client claude-code" },
        { cls: "", text: "" },
        { cls: "t-muted", text: "# Underlying stdio bridge invoked by the client:" },
        { cls: "t-ok", text: 'pumice mcp --remote-url https://kvm-box:8443 --token "$PUMICE_AGENT_TOKEN"' }
      ]
    },
    cursor: {
      copy: [
        'pumice remote add home --url https://kvm-box:8443 --token "$PUMICE_OP_TOKEN" --use',
        "pumice token mint --sandbox sb-01 --branch feat/fix --ttl 1h",
        "pumice mcp config --client cursor",
        'pumice mcp --remote-url https://kvm-box:8443 --token "$PUMICE_AGENT_TOKEN"'
      ].join("\n"),
      lines: [
        { cls: "t-muted", text: "# 1. Register your Linux /dev/kvm host and mint a scoped agent token" },
        { cls: "t-cmd", text: 'pumice remote add home --url https://kvm-box:8443 --token "$PUMICE_OP_TOKEN" --use' },
        { cls: "t-cmd", text: "pumice token mint --sandbox sb-01 --branch feat/fix --ttl 1h" },
        { cls: "", text: "" },
        { cls: "t-muted", text: "# 2. Write Cursor MCP server entry (~/.cursor/mcp.json)" },
        { cls: "t-cmd", text: "pumice mcp config --client cursor" },
        { cls: "", text: "" },
        { cls: "t-muted", text: "# Underlying stdio bridge invoked by Cursor:" },
        { cls: "t-ok", text: 'pumice mcp --remote-url https://kvm-box:8443 --token "$PUMICE_AGENT_TOKEN"' }
      ]
    },
    codex: {
      copy: [
        'pumice remote add home --url https://kvm-box:8443 --token "$PUMICE_OP_TOKEN" --use',
        "pumice token mint --sandbox sb-01 --branch feat/fix --ttl 1h",
        "pumice mcp config --client codex",
        'pumice mcp --remote-url https://kvm-box:8443 --token "$PUMICE_AGENT_TOKEN"'
      ].join("\n"),
      lines: [
        { cls: "t-muted", text: "# 1. Register your Linux /dev/kvm host and mint a scoped agent token" },
        { cls: "t-cmd", text: 'pumice remote add home --url https://kvm-box:8443 --token "$PUMICE_OP_TOKEN" --use' },
        { cls: "t-cmd", text: "pumice token mint --sandbox sb-01 --branch feat/fix --ttl 1h" },
        { cls: "", text: "" },
        { cls: "t-muted", text: "# 2. Emit Codex CLI MCP configuration (~/.codex/config.toml)" },
        { cls: "t-cmd", text: "pumice mcp config --client codex" },
        { cls: "", text: "" },
        { cls: "t-muted", text: "# Underlying stdio bridge invoked by Codex:" },
        { cls: "t-ok", text: 'pumice mcp --remote-url https://kvm-box:8443 --token "$PUMICE_AGENT_TOKEN"' }
      ]
    },
    generic: {
      copy: [
        'pumice remote add home --url https://kvm-box:8443 --token "$PUMICE_OP_TOKEN" --use',
        "pumice token mint --sandbox sb-01 --branch feat/fix --ttl 1h",
        "pumice mcp config --client generic",
        'pumice mcp --remote-url https://kvm-box:8443 --token "$PUMICE_AGENT_TOKEN"'
      ].join("\n"),
      lines: [
        { cls: "t-muted", text: "# 1. Register your Linux /dev/kvm host and mint a scoped agent token" },
        { cls: "t-cmd", text: 'pumice remote add home --url https://kvm-box:8443 --token "$PUMICE_OP_TOKEN" --use' },
        { cls: "t-cmd", text: "pumice token mint --sandbox sb-01 --branch feat/fix --ttl 1h" },
        { cls: "", text: "" },
        { cls: "t-muted", text: "# 2. Print generic mcpServers JSON for any stdio MCP host" },
        { cls: "t-cmd", text: "pumice mcp config --client generic" },
        { cls: "", text: "" },
        { cls: "t-muted", text: "# Direct stdio bridge command:" },
        { cls: "t-ok", text: 'pumice mcp --remote-url https://kvm-box:8443 --token "$PUMICE_AGENT_TOKEN"' }
      ]
    }
  };

  function renderLines(preEl, lines) {
    preEl.textContent = "";
    lines.forEach(function (entry, idx) {
      if (entry.cls) {
        var span = document.createElement("span");
        span.className = entry.cls;
        span.textContent = entry.text;
        preEl.appendChild(span);
      } else {
        preEl.appendChild(document.createTextNode(entry.text));
      }
      if (idx < lines.length - 1) {
        preEl.appendChild(document.createTextNode("\n"));
      }
    });
  }

  function copyText(text, button) {
    if (!button) return;
    var original = button.dataset.originalLabel || button.textContent;
    button.dataset.originalLabel = original;

    function markCopied() {
      button.textContent = "Copied";
      button.classList.add("is-copied");
      window.clearTimeout(button._copyTimer);
      button._copyTimer = window.setTimeout(function () {
        button.textContent = original;
        button.classList.remove("is-copied");
      }, 1500);
    }

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(markCopied).catch(function () {
        fallbackCopy(text, markCopied);
      });
    } else {
      fallbackCopy(text, markCopied);
    }
  }

  function fallbackCopy(text, onSuccess) {
    var area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    try {
      if (document.execCommand("copy")) {
        onSuccess();
      }
    } finally {
      document.body.removeChild(area);
    }
  }

  function setupTabGroup(tabsSelector, onSelect) {
    var tabs = Array.prototype.slice.call(document.querySelectorAll(tabsSelector));
    if (tabs.length === 0) return;

    function activate(tab, focusTab) {
      tabs.forEach(function (t) {
        var active = t === tab;
        t.setAttribute("aria-selected", active ? "true" : "false");
        if (active) {
          t.removeAttribute("tabindex");
        } else {
          t.setAttribute("tabindex", "-1");
        }
      });
      if (focusTab) {
        tab.focus();
      }
      onSelect(tab);
    }

    tabs.forEach(function (tab, index) {
      tab.addEventListener("click", function () {
        activate(tab, false);
      });
      tab.addEventListener("keydown", function (event) {
        var nextIndex = null;
        if (event.key === "ArrowRight") {
          nextIndex = (index + 1) % tabs.length;
        } else if (event.key === "ArrowLeft") {
          nextIndex = (index - 1 + tabs.length) % tabs.length;
        } else if (event.key === "Home") {
          nextIndex = 0;
        } else if (event.key === "End") {
          nextIndex = tabs.length - 1;
        }
        if (nextIndex !== null) {
          event.preventDefault();
          activate(tabs[nextIndex], true);
        }
      });
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    var activeStepKey = "push";
    var activeClientKey = "claude-code";

    var stagePre = document.getElementById("stage-output");
    var stagePanel = document.getElementById("panel-stage");
    var copyStageBtn = document.getElementById("copy-stage-btn");

    var mcpPre = document.getElementById("mcp-output");
    var mcpPanel = document.getElementById("panel-mcp");
    var copyMcpBtn = document.getElementById("copy-mcp-btn");

    document.querySelectorAll("[data-copy-source]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var targetId = btn.getAttribute("data-copy-source");
        var sourceEl = targetId ? document.getElementById(targetId) : null;
        if (sourceEl) {
          copyText(sourceEl.textContent.trim(), btn);
        }
      });
    });

    setupTabGroup('[role="tab"][data-step]', function (tab) {
      var stepKey = tab.getAttribute("data-step");
      var spec = STAGE_STEPS[stepKey];
      if (!spec || !stagePre) return;
      activeStepKey = stepKey;
      if (stagePanel) {
        stagePanel.setAttribute("aria-labelledby", tab.id);
      }
      renderLines(stagePre, spec.lines);
    });

    if (copyStageBtn) {
      copyStageBtn.addEventListener("click", function () {
        var spec = STAGE_STEPS[activeStepKey];
        if (spec) {
          copyText(spec.copy, copyStageBtn);
        }
      });
    }

    setupTabGroup('[role="tab"][data-client]', function (tab) {
      var clientKey = tab.getAttribute("data-client");
      var spec = MCP_CLIENTS[clientKey];
      if (!spec || !mcpPre) return;
      activeClientKey = clientKey;
      if (mcpPanel) {
        mcpPanel.setAttribute("aria-labelledby", tab.id);
      }
      renderLines(mcpPre, spec.lines);
    });

    if (copyMcpBtn) {
      copyMcpBtn.addEventListener("click", function () {
        var spec = MCP_CLIENTS[activeClientKey];
        if (spec) {
          copyText(spec.copy, copyMcpBtn);
        }
      });
    }
  });
})();
