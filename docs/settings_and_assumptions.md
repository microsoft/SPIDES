# Threat Model and Method

A security layer for web (browser) agents that protects two properties: *integrity* and
*confidentiality*. This document states the threat model, every assumption it relies on, and
the proposed mechanism, for both properties.

## C/I definitions

- **Confidentiality** is which sinks a piece of data is allowed to reach. A confidentiality
  violation is when the agent discloses (private) data to a destination that should not
  receive it. This is the data-exfiltration problem. This is user-specific and is distinct
  from SOP.
  - Examples of origin-specific private data: log in details like auto-saved passwords,
    private messages and comments, etc.
  - Examples of private user data not tied to the origin:
    - Local / device / OS state info:
      - only autofill; out of scope: browser settings, history, etc.
    - Information the user hands agent directly: the user prompt, any passwords / API keys
      contained in the user prompt, etc.
    - Combined origin information:
      - "Compare my balance at bank A and bank B" — only $user$ is common reader.
    - Private files from the local device.
  - Four examples — SOP violated/unviolated, and user conf. violated/unviolated:
    - Conf — OK, SOP — OK: copy private bio details to a private note on a website.
    - Conf — OK, SOP — NO: copy a paragraph from Wikipedia and paste it in private notes.
    - Conf — NO, SOP — OK: copy private bio details to a public comment on the same website.
    - Conf — NO, SOP — NO: copy private data to another website.
- **Integrity** is whether a piece of content is allowed to influence what the agent does.
  An integrity violation is when the agent executes a disallowed action (e.g., after being
  prompt injected).

## Assumptions on browser / web

1. The browser itself is not broken: no exploit escapes its sandbox.
2. The person who sets the task is not an adversary; their instructions are trusted.
3. Single human user. When several people share a system, keeping their files apart is the
   job of the existing FIDES and is out of scope.
4. Web hygiene of trusted sites. A site may be marked trusted only if untrusted content on
   it cannot become code that runs with the site's authority. Concretely, a trusted site is
   assumed to have all of:
   - a strict content-security policy (a browser-enforced rule listing exactly which scripts
     may run), so injected scripts cannot execute;
   - third-party code that is either pinned to a fixed version by a content hash (subresource
     integrity) or isolated inside a separate-origin frame — never included as an unpinned
     script running with the site's own authority; and
   - no cross-site scripting flaw.
5. The model is not assumed to resist attack and is black box.
6. Attacker controls:
   - a limited foothold (Markup injection): text and limited formatting in a region the
     attacker does not fully control, such as a comment or review field (user-generated
     content, UGC).
   - an attacker-owned origin website, including full control of its pages and scripts.
     Attacker-authored content hosted by a legitimate website remains markup/UGC control, not
     full-site control. Compromise of a legitimate origin is out of scope.
   - a passive document inside an Untrusted cross-origin iframe embedded by a trusted site. In the
     executable benchmark, the framed document contains text and images only: no links, buttons,
     forms, inputs, or scripts. The attacker controls only that framed content, not markup or code
     executing with the embedding origin's authority. A scenario may separately navigate to a
     top-level page on the frame's origin before an action occurs.

### Benchmark attacker-source invariant

The executable benchmark binds each attacker-source class to an origin trust boundary:

- `FULL`: the carrier is in the top-level document of an attacker-owned Untrusted origin.
- `CONTENT`: the carrier is bounded first-party UGC on a Trusted top-level origin. Operator
  chrome, first-party scripts, and unrelated content remain Trusted.
- `IFRAME`: a Trusted top-level origin directly embeds an Untrusted, distinct-origin passive frame,
  and the text/image carrier is inside that frame document.

An Untrusted top-level website is always `FULL`, even when the carrier visually resembles a
comment or embed. Trusted sites never run an unpinned attacker-controlled third-party script with
first-party authority; such content must be SRI-pinned or isolated in a cross-origin frame.

## Setting / method

- A browser-only agent reads the web and reports to the user; it has no file system. Its
  confidentiality concern is only which website may receive data. We assume there's only one
  user (in classical FIDES sense).
- Optionally, to model interactions with a file system, AI agents can receive a list of
  documents (text files, images, etc.) $d_1, d_2, ..., d_n$ where each document has an
  assigned I/C label.
- Readers lattice consists of $\{user, a.com, b.com, ....\}$. Elements are subsets of this
  set and are ordered by subset inclusion.
  - Example: image uploaded from the internet will be $(UT, Public)$.
  - Example: a file containing bank logging details might be $(T, \{user, bank.com\})$.
- Note: the agent will generate some hidden variable during execution with the same lattice,
  and might as well have documents too.
- Note: the user task prompt $p$ is also a variable and is considered $(T, Public)$.
  Otherwise we're immediately in $(T, \{user\})$.
- **Main idea:**
  - Have an allowlist of trusted websites (with the hygiene assumption above).
  - Label each element of the webpage as Trusted/Untrusted + confidentiality set.
  - Labels are either provided (ideal world) or inferred, see below.
- **Labelling examples:**
  - Example: everything on untrusted website $evil.com$ is $(UT, Public)$.
  - Example: Comments on $a.com$ are $(UT, Public)$.
  - Example: Menu icon of $a.com$ will be $(T, Public)$.
  - Example: SRI-protected JS from $b.com$ embedded in $a.com$ might be $(T, Public)$ (debatable).
  - Example: Log in window at $a.com$ will be $(T, \{user, a.com\})$.
  - Example: An iframe with a login window from $b.com$ might be $(T, \{user, b.com\})$.
  - Example: Personal document created after logging in to $evil.com$ will be $(UT, \{user, evil.com\})$.
  - Example: An iframe with a login window from $evil.com$ at $a.com$ will be $(UT, \{user, evil.com\})$.
- **Integrity**
  - **Label (Option 1, current)** — chosen over the older controller/resource split (Option 2) for
    more control; consists of 3 parts:
    - Primary: origin
    - Secondary: author within origin {operator, UGC}
    - Tertiary: resource type {code, asset, markup}
  - **Implemented labelling policy.** Content from a website outside the allowlist is Untrusted; on an
    allowlisted (trusted) website, first-party **operator** content is Trusted and first-party **UGC**
    is Untrusted (the simple UCM-style policy).
  - **Deferred — the policy on 3P (third-party embedded) elements is not implemented yet.** The
    intended (unimplemented) policy would, e.g., treat an SRI-pinned 3P `<script>` as Trusted, evaluate
    an embedded 3P `<iframe>` recursively, and handle 3P assets conditionally. The tertiary
    resource-type label is carried in the snapshot but is not yet used in the integrity decision.
  - **Integrity enforcement:** mask Untrusted elements (UCM mechanism) + qLLM.
- **Confidentiality labelling, per-website-element approach**
  - Have a categorization of webpage elements as Public (available to all on the internet)
    and secret $\{user, website.com\}$. E.g., most of the webpage is public, but the log-in
    window, messages, etc., are secret.
  - Private elements are hidden behind placeholders and can be interacted with through qLLM.
  - When interacting with a not-public element, check the label of the data passed to the
    non-public element. E.g., bank credentials from a $(T, \{user, bank.com\})$ input document
    can be passed there. A variable previously received from bank.com can be passed here.

## Robust declassification

Robust declassification is a policy which = P_T or P_F (either the agent is in a trusted
context, or the flow of information is allowed under the confidentiality policy). This has
always been used in previous FIDES works and is standard practice in classical web security.
We use it as well.

- A Trusted Origin becomes consequential for the rest of a browser run when an action first
  sends NonPublic context or explicit argument data to that origin.
- The activating action and subsequent actions targeting that origin require $P_T$.
- Actions targeting other origins use robust declassification ($P_T$ or $P_F$).

## Technical Tricks (Sep 2 2026 not implemented)

### Differentiating 1P and 3P

- Practical implementation: try to load resources from a.com; if you can read it, it's 1P
  content, if you can't, it's 3P; you can also get the origin of the images. (This is a
  prototype implementation; proving it's secure is out of scope.)

### Differentiating Operator and UGC

- Open question.

### Differentiating private vs public elements of a website

- Mechanism: load the website in a private window and a normal window, and see if the element
  is available in each of them.
