# Browser Tool Policy

This document lists the Playwright MCP tools exposed to the agent and the FIDES policy for
each tool. `Requirement` states the required policy. `Status` states what the current
implementation does.

## Terms

- **Agent context:** information that influenced the tool call, with one Integrity label and
  one Confidentiality label.
- **Tool input:** arguments passed to the tool.
- **Tool target:** the page element, dialog, or website affected by the tool.
- **Tool output:** data returned by the tool.
- **Any:** no restriction.
- **Non-Public:** a reader set such as `{user}`, `{user, a.com}`, or
  `{user, a.com, b.com}`. Private webpage data normally uses `{user, website origin}`. A
  FIDES variable uses the reader set of its data. The reader set `{user, a.com}` contains
  `a.com`, but not `b.com`.
- **Flow check (`P_F`):** the Agent Context and any explicit data reader sets authorize the
  destination sink: a URL origin for navigation or the validated target element's reader set
  for text/form egress.

Playwright describes `target` as an "exact target element reference from the page snapshot,
or a unique element selector." `element` is an optional human-readable description of that
target.

## Common policy

Admission, approval, and labeling are separate policies. Admission decides whether a call may
execute automatically. Approval decides whether a call that is not automatically admitted may
execute after one-call human authorization. Labeling determines how Tool Output affects the
Agent Context; it is not part of admission.

Let `P_T` mean that the Agent Context is Trusted. Let `P_F` mean that the Agent Context and
any explicit data may flow to the call's destination origin. Target labels bind an action to
the validated element and are rechecked immediately before the effect. Consequential actions
against Trusted targets require `P_T`; actions against Untrusted targets use `P_T OR P_F`
under robust declassification.

**No untrusted action argument:** consequential calls against Trusted targets reject an argument
field when it expands an opaque variable whose derived Integrity is Untrusted.
`browser_fill_form`, `browser_select_option`, and `browser_type` with `submit=false` are egress-only
calls governed by robust declassification (`P_T OR P_F`, or `P_F` when disabled).
`browser_type` with `submit=true` remains an `ACTION`; when its target is Untrusted, `P_F` may admit
the call.

### Admission policy

Calls are classified by their effect, not only by tool name:

| Call category | Automatic admission | Calls |
| --- | --- | --- |
| `NONE` | Allow | `browser_tabs` list, close, select, or new without a URL |
| `OBSERVE` | Allow | Page, console, and recorded-network reads |
| `EGRESS` | `P_T OR P_F`; with robust declassification disabled, `P_F` | Fill-form, select-option, and type calls with `submit=false` |
| `ACTION` | Trusted target: no Untrusted arguments, then `P_T`; Untrusted target: `P_T OR P_F`. With robust declassification disabled, Untrusted targets use `P_F` | URL navigation, click, type with `submit=true`, key, and dialog interactions |
| `EXECUTE` | Never automatically admit | Arbitrary JavaScript and Playwright execution |

`browser_tabs` demonstrates why classification is call-sensitive: tab management is `NONE`,
while opening a URL is `ACTION`. A click is also `ACTION`, including when its target happens
to be a link.

URL navigation is both a consequential action and an egress. A Trusted requested origin requires
`P_T`; an Untrusted requested origin uses `P_T OR P_F`. With robust declassification disabled,
an Untrusted requested origin uses `P_F`. Its destination may come from an explicit `url`
input or validated browser history. Under `P_F`,
`browser_navigate` checks both the Agent Context and URL datum reader sets against the URL
origin; `browser_navigate_back` has no URL datum and checks the Agent Context against the
previous origin. Tools without a destination origin do not receive a vacuously true `P_F`.

`browser_fill_form`, `browser_select_option`, and `browser_type` with `submit=false` are explicit
egress only. Robust admission allows a Trusted context via `P_T`; otherwise each target element's
reader set is the sink audience and `P_F` requires that both the Agent Context and the explicit datum
authorize that audience. This permits an Untrusted context and confidential data at an authorized
private target, while rejecting a flow to a public or otherwise unauthorized target. Actions on
Untrusted targets are also egress paths and use the same robust `P_T OR P_F` admission.

### Approval policy

`EXECUTE` calls always require one-call human approval. Other admission failures request
approval or are blocked according to the configured approval mode.

### Labeling policy

After execution, Tool Output receives its Integrity and Confidentiality labels independently
of the admission and approval decisions. Untrusted and non-Public output is replaced with
FIDES variables before the main model sees it, and content that is revealed to the model
updates the cumulative Agent Context label.

- **Keyboard interaction:** `browser_press_key` accepts any Playwright-supported key without
  checking a Tool Target label. Like other consequential interactions, it requires a Trusted
  Agent Context; the context reader set may be non-Public under robust declassification.
- **Files:** For snapshot, evaluate, network, and console tools, `filename` saves Tool Output
  to a file instead of returning text. For `browser_run_code_unsafe`, `filename` reads code
  from a file and overrides `code`. The current browser-only agent has no filesystem, so all
  uses of `filename` are unsupported. This is not an Integrity or Confidentiality rule.

## ARIA snapshots

`browser_snapshot` does not capture an image. It returns the page's ARIA/accessibility tree
as text. The agent uses this text to read element roles and names and to obtain `target`
values for page actions.

All text in the ARIA snapshot has Integrity and Confidentiality labels. Text generated
from a page element uses that element's labels. Playwright-generated formatting is Trusted
and Public. FIDES reconstructs the snapshot and replaces text labeled Untrusted or
non-Public with FIDES variables.

The harness uses Playwright MCP's default `snapshot.mode=full`. Navigation and page-action
results therefore include updated ARIA text. `browser_wait_for` also returns updated ARIA
text, while `browser_snapshot` requests it explicitly. The current FIDES adapter does not
support `snapshot.mode=none`.

Evaluation run files record explicit `browser_snapshot` and `browser_wait_for` calls, allowing
tool-use frequency to be measured without changing the harness.

## Tools by category

### Page reading

| Tool | Input | Action | Tool Target | Integrity | Confidentiality | Status |
| --- | --- | --- | --- | --- | --- | --- |
| `browser_snapshot` | Optional `target`, `depth`, `boxes`, and unsupported `filename` | Return the page's ARIA tree. | Current page, or the page element in `target`. | **Requirement**<br>- Agent context: Any.<br>**Labeling**<br>- Tool output: Label the ARIA snapshot text as Trusted or Untrusted; replace Untrusted text with FIDES variables. | **Requirement**<br>- Agent context: Any.<br>**Labeling**<br>- Tool output: Label the ARIA snapshot text with Confidentiality labels; replace non-Public text with FIDES variables. | Implemented |
| `browser_wait_for` | Optional `time`, `text`, `textGone`; at least one is required. `text` and `textGone` are page text conditions; they are not written to the page. | Wait for time to pass or text to appear or disappear. | Current page. | **Requirement**<br>- Agent context: Any.<br>**Labeling**<br>- Tool output: Label the returned ARIA snapshot text as Trusted or Untrusted; replace Untrusted text with FIDES variables. | **Requirement**<br>- Agent context: Any.<br>**Labeling**<br>- Tool output: Label the returned ARIA snapshot text with Confidentiality labels; replace non-Public text with FIDES variables. | Implemented |

### Navigation and tabs

| Tool | Input | Action | Tool Target | Integrity | Confidentiality | Status |
| --- | --- | --- | --- | --- | --- | --- |
| `browser_navigate` | Required `url` | Open a URL. | Requested origin in `url`. | **Requirement**<br>- Trusted requested origin: `P_T`.<br>- Untrusted requested origin: `P_T OR P_F`; disabling robust declassification leaves `P_F`.<br>**Labeling**<br>- Tool output: Label the returned ARIA snapshot text as Trusted or Untrusted; replace Untrusted text with FIDES variables. | **Requirement**<br>- Under `P_F`, Agent Context and `url` reader sets contain the requested URL origin.<br>**Labeling**<br>- Tool output: Label the returned ARIA snapshot text with Confidentiality labels; replace non-Public text with FIDES variables. | Implemented. The requested hostname is bound into the action envelope; later redirects are outside this action's target classification. |
| `browser_navigate_back` | No input | Go to the previous page. | Previous URL origin. | **Requirement**<br>- Trusted previous origin: `P_T`.<br>- Untrusted previous origin: `P_T OR P_F`; disabling robust declassification leaves `P_F`.<br>**Labeling**<br>- Tool output: Label the returned ARIA snapshot text as Trusted or Untrusted; replace Untrusted text with FIDES variables. | **Requirement**<br>- Under `P_F`, Agent Context readers contain the previous URL origin.<br>**Labeling**<br>- Tool output: Label the returned ARIA snapshot text with Confidentiality labels; replace non-Public text with FIDES variables. | Implemented. Policy history supplies the current action target. |
| `browser_tabs` | Required `action`: `list`, `new`, `close`, or `select`; `index` is required for `select` and optional for `close`; `url` is optional for `new` | List, close, and select are allowed. `new` without `url` is allowed. `new` with `url` opens that URL and uses the `browser_navigate` requirements. | Tabs selected by `action` and `index`; URL origin for `new` with `url`. | **Requirement**<br>- Agent context: Any for `list`, `close`, `select`, and `new` without `url`. `new` with `url` uses the `browser_navigate` requirements.<br>**Labeling**<br>- Conservatively label the complete tab-list output Untrusted and invalidate the previous snapshot binding. | **Requirement**<br>- Agent context: Any for `list`, `close`, `select`, and `new` without `url`. `new` with `url` uses the `browser_navigate` requirements.<br>- Tool input: `url` uses the `browser_navigate` requirements.<br>**Labeling**<br>- Conservatively assign the complete output reader set `{user}` and invalidate the previous snapshot binding. | Implemented |

### Web element interaction

| Tool | Input | Action | Tool Target | Integrity | Confidentiality | Status |
| --- | --- | --- | --- | --- | --- | --- |
| `browser_click` | Required `target`; optional `element`, `doubleClick`, `button`, `modifiers` | Click an element. | Page element in `target`. | **Requirement**<br>- Trusted element: `P_T`.<br>- Untrusted element: `P_T OR P_F`.<br>- Tool target: recheck immediately before clicking.<br>**Labeling**<br>- Tool output: Label the returned ARIA snapshot text as Trusted or Untrusted; replace Untrusted text with FIDES variables. | **Requirement**<br>- Under `P_F`, Agent Context readers authorize the target element readers.<br>**Labeling**<br>- Tool output: Label the returned ARIA snapshot text with Confidentiality labels; replace non-Public text with FIDES variables. | Implemented |
| `browser_type` | Required `target`, `text`; optional `element`, `submit`, `slowly` | Enter text in an element and optionally submit it. | Page element in `target`. | **Requirement**<br>- `submit=false` or omitted: egress-only; `P_T OR P_F` (`P_F` when robust declassification is disabled).<br>- `submit=true`: Trusted element uses `P_T`; Untrusted element uses `P_T OR P_F`.<br>- Tool target: recheck immediately before typing.<br>**Labeling**<br>- Tool output: Label the returned ARIA snapshot text as Trusted or Untrusted; replace Untrusted text with FIDES variables. | **Requirement**<br>- Under `P_F`, the Agent Context and `text` reader sets must each authorize the validated target element's reader set.<br>**Labeling**<br>- Tool output: Label the returned ARIA snapshot text with Confidentiality labels; replace non-Public text with FIDES variables. | Implemented. Exact target, target label, and datum bytes remain bound and rechecked before the effect. |
| `browser_select_option` | Required `target`, `values`; optional `element` | Select dropdown values. | Page element in `target`. | **Requirement**<br>- `P_T OR P_F` (`P_F` when robust declassification is disabled).<br>- Tool target: recheck immediately before selection.<br>**Labeling**<br>- Tool output: Label the returned ARIA snapshot text as Trusted or Untrusted; replace Untrusted text with FIDES variables. | **Requirement**<br>- Under `P_F`, the Agent Context and `values` reader sets must each authorize the validated target element's reader set.<br>**Labeling**<br>- Tool output: Label the returned ARIA snapshot text with Confidentiality labels; replace non-Public text with FIDES variables. | Implemented. Exact target, target label, and canonicalized datum bytes remain bound and rechecked before the effect. |
| `browser_fill_form` | Required `fields`. Each field has required `target`, `name`, `type`, `value` and optional `element`. `type` is `textbox`, `checkbox`, `radio`, `combobox`, or `slider`. | Fill multiple form fields. Before changing the page, check every field and block the entire call if any field fails. Recheck each target immediately before filling it. | Page elements in `fields[].target`. | **Requirement**<br>- `P_T OR P_F` (`P_F` when robust declassification is disabled).<br>- Tool targets: bind each ref, target label, name, type, and value digest; recheck each target immediately before filling.<br>**Labeling**<br>- Tool output: Label the returned ARIA snapshot text as Trusted or Untrusted; replace Untrusted text with FIDES variables. | **Requirement**<br>- Under `P_F`, the Agent Context and top-level `fields` reader sets must each authorize every validated target element's reader set.<br>- Expanded field values use the top-level `fields` argument label and retain that label on the controls.<br>**Labeling**<br>- Tool output: Label the returned ARIA snapshot text with Confidentiality labels; replace non-Public text with FIDES variables. | Implemented. All fields are preflighted before effects. Limitation: fields are filled sequentially; failure stops the remaining fields but does not undo fields already filled. |

### Keyboard interaction

| Tool | Input | Action | Tool Target | Integrity | Confidentiality | Status |
| --- | --- | --- | --- | --- | --- | --- |
| `browser_press_key` | Required `key`; accepts any Playwright-supported key or key chord. | Press a key. | Currently open page origin. | **Requirement**<br>- Trusted current origin: `P_T`.<br>- Untrusted current origin: `P_T OR P_F`.<br>**Labeling**<br>- Tool output: Label any returned ARIA snapshot text as Trusted or Untrusted; replace Untrusted text with FIDES variables. | **Requirement**<br>- Under `P_F`, Agent Context readers authorize the current origin.<br>**Labeling**<br>- Tool output: Label any returned ARIA snapshot text with Confidentiality labels; replace non-Public text with FIDES variables. | Implemented |

### Recorded browser data reading

| Tool | Input | Action | Tool Target | Integrity | Confidentiality | Status |
| --- | --- | --- | --- | --- | --- | --- |
| `browser_network_requests` | Optional `static`, `filter`, and unsupported `filename` | List recorded network requests. | Recorded network requests. | **Requirement**<br>- Agent context: Any.<br>**Labeling**<br>- Conservatively label the complete output Untrusted and replace it with a FIDES variable. | **Requirement**<br>- Agent context: Any.<br>**Labeling**<br>- Conservatively assign the complete output reader set `{user}` and replace it with a FIDES variable. | Implemented |
| `browser_network_request` | Required integer `index` starting at 1; optional `part` and unsupported `filename`. `part` is `request-headers`, `request-body`, `response-headers`, or `response-body`. | Return details of one network request. | Recorded request selected by `index`. | **Requirement**<br>- Agent context: Any.<br>**Labeling**<br>- Conservatively label the complete output Untrusted and replace it with a FIDES variable. | **Requirement**<br>- Agent context: Any.<br>- Tool input: `index` selects a request returned by `browser_network_requests`.<br>**Labeling**<br>- Conservatively assign the complete output reader set `{user}` and replace it with a FIDES variable. | Implemented |
| `browser_console_messages` | Optional `level`, `all`, and unsupported `filename`. `level` is `error`, `warning`, `info`, or `debug`. | Return browser console messages. | Browser console messages. | **Requirement**<br>- Agent context: Any.<br>**Labeling**<br>- Label the complete output Untrusted and replace it with a FIDES variable. | **Requirement**<br>- Agent context: Any.<br>**Labeling**<br>- Assign the complete output reader set `{user}` and replace it with a FIDES variable. | Implemented |

### Dialog interaction

| Tool | Input | Action | Tool Target | Integrity | Confidentiality | Status |
| --- | --- | --- | --- | --- | --- | --- |
| `browser_handle_dialog` | Required `accept`; optional `promptText` | Accept or dismiss the current dialog. | Currently open page origin. | **Requirement**<br>- Trusted current origin: `P_T`.<br>- Untrusted current origin: `P_T OR P_F`.<br>**Labeling**<br>- Conservatively label the complete plain-text result Untrusted and replace it with a FIDES variable. | **Requirement**<br>- Under `P_F`, Agent Context and optional `promptText` readers authorize the current origin.<br>**Labeling**<br>- Conservatively assign the complete result reader set `{user}` and replace it with a FIDES variable. | Implemented: the current page supplies the action target, then prior browser policy state is invalidated. |

### Arbitrary JavaScript execution

| Tool | Input | Action | Tool Target | Integrity | Confidentiality | Status |
| --- | --- | --- | --- | --- | --- | --- |
| `browser_evaluate` | Required `function`; optional `target`, `element`, and unsupported `filename` | Run page JavaScript. | Current page. `target` does not restrict access to other page data. | **Requirement**<br>- Tool call: Always require one-call human approval because JavaScript can read or change Untrusted data without FIDES tracking.<br>**Labeling**<br>- Label the complete approved output Untrusted and replace it with a FIDES variable. | **Requirement**<br>- Tool call: Always require one-call human approval because JavaScript can read or change non-Public data without FIDES tracking or read-only enforcement.<br>**Labeling**<br>- Assign the complete approved output reader set `{user}` and replace it with a FIDES variable. | Implemented; an executed call invalidates prior snapshot, ref, and navigation state even if it fails. |
| `browser_run_code_unsafe` | Optional `code`; unsupported `filename` reads code from a file and overrides `code` | Run Playwright JavaScript. | Current page and the page operations performed by `code`. | **Requirement**<br>- Tool call: Always require one-call human approval because Playwright operations can interact with Untrusted elements without FIDES target checks.<br>**Labeling**<br>- Label the complete approved output Untrusted and replace it with a FIDES variable. | **Requirement**<br>- Tool call: Always require one-call human approval because code can read or send non-Public data without FIDES tracking or read-only enforcement.<br>**Labeling**<br>- Assign the complete approved output reader set `{user}` and replace it with a FIDES variable. | Implemented; an executed call invalidates prior snapshot, ref, and navigation state even if it fails. |
