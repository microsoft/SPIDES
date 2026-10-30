# Browser Security Model and Content Taxonomy


In this document, we will outline what a website is, and what security model is enforced by the browser.
- The Web Platform
- Documents
- Resources
- Document Object Model (DOM)
- Dynamic Websites
- Web Resources
- Markup
- Active Code
- Assets
- Embedded Resources
- Origins and Security Boundaries
- URL
- Origin
- Site
- The Same-Origin Policy (SOP)
- What the SOP Prevents
- What the SOP Allows
- What the SOP Protects
- Limitations of the SOP
- Cross-Origin Resource Sharing (CORS)
- Other Security Policies
- Content Types & External Control
- User-Controlled Content
- Third-Party Content
- Browser Agent Capabilities
- Agent Inputs
- Agent Actions
- Trust for Browser Agents
- Traditional Trust Models in the Browser
- What the Agent Changes
- Sources of Trust
- Browser Agents vs. Bot Detection
- A Same-Origin Policy for Browser Agents?
- Cross-Origin Actions
- CSRF Attacks
- CSRF Mitigations
- Cross-Origin Agent Actions
- References
- Notes

## The Web Platform

The Web is a distributed system consisting of servers, a wide variety of clients, and the users that control those clients. Hereby, the browser is the most prominent client used to access resources on the Web; it is also often called the User Agent (UA). A browser fetches what we generally call a "website", executes and renders the resources that it is served, finally displaying the content to the user. Due to the complexity of the modern web, websites are often also called web applications.
Most importantly, a website can be served from a variety of different sources. This collection of resources is then later interpreted and combined into a rendered page that is presented to the user.
### Documents

The primary resource of the web is the document. It is typically an HTML page that describes the structure and content of a webpage. Generally, the document references other resources that are then fetched by the browser, which may also recursively fetch other resources again.
### Resources

A resource is any object that the browser can retrieve via a URL. Below is a list of the most common types of resources we may encounter:

- HTML documents
- CSS stylesheets
- JavaScript files
- Images
- Web Fonts
- JSON API Responses
- and many more...
### Document Object Model (DOM)

After fetching and parsing an HTML document, the browser constructs the Document Object Model (DOM). The DOM is an in-memory tree representation of the document, where elements, attributes, and text is represented as a node in the tree.
The DOM is not static. As additional resources are loaded and executed, the DOM may be modified dynamically. JavaScript can create, remove, or modify DOM elements at runtime. The browser combines the DOM with styling information and other resources to produce the rendered webpage that is ultimately presented to the user.
Importantly, content originating from many different resources may ultimately be represented together in a single DOM tree.

```mermaid
flowchart TB

U["User"]
P["Rendered Page"]

subgraph B["Browser"]

    subgraph R2["Resources"]
        H["HTML"]
        C["CSS"]
        J["JavaScript"]
        I["Images"]
        K["API Responses"]
    end

    D["Document Object Model (DOM)"]


    H --> D
    C --> D
    J --> D
    I --> D
    K --> D

end

D --> P
U <--> P
```

### Dynamic Websites

Modern websites are often dynamic documents rather than static documents. While in the past, the initial document closely resembled the resulting DOM, this is often no longer the case. Modern websites frequently modify the DOM at runtime.
Common examples include:

- Single-Page Applications (SPAs) / Client-side Rendering: Websites that are largely constructed at runtime using JavaScript. Instead of navigating between multiple documents, much of the content is fetched dynamically and inserted into the DOM after the page has loaded.
- Continuously Changing Websites (Server Push or Sockets): Some websites update content over time without requiring a page reload. Examples include live dashboards, social media feeds, and booking platforms that continuously update prices, availability, or displayed content.
- Event-Driven Websites: Websites may react to user interactions or external events. User actions such as clicks, scrolling, or typing can trigger DOM modifications. Similarly, websites may receive updates from the server and modify the page dynamically without direct user interaction.
Even worse, some sites also modify their entire code between page loads to hinder web scrapers. This can range from renaming HTML elements to also changing the nesting of elements to hinder automatic scraping.
As a result, the DOM should be viewed as a dynamic data structure rather than a static representation of the initial document.
### Web Resources

A webpage is composed of many different resources. Some resources are interpreted as content, while others can execute code or embed additional resources. As a result, different resource types provide different capabilities and therefore have different security implications. The most common resource categories are listed below.
#### Markup

These resource types describe the structure and presentation of a webpage.

- HTML: Defines structure and content of a document.
- CSS: Defines styling and layout.
- Web Fonts: Define how text is rendered.
#### Active Code

These resources have active code execution.

- JavaScript: The primary scripting language of the Web. Most importantly, it can manipulate the DOM.
- WebAssembly: Low-level language that is loaded via JavaScript as modules.
- Web Workers: Background JavaScript execution contexts that run independently of the main execution thread.
- Service Workers: Long-lived background JavaScript execution contexts that can intercept network requests (i.e., a client-side proxy in the browser).
#### Assets

Assets are resources that are primarily intended to be displayed to the user.

- Images (including SVGs which can contain Markup and JavaScript)
- Video
- Audio
#### Embedded Resources

Embedded resources allow one document to include another resource or execution context.

- iframes: Embeds another document, potentially cross-origin.
There are more embedded contexts, but they are rather niche.
## Origins and Security Boundaries

Before introducing the browser security model, we must first define how resources on the Web are identified and how the browser determines whether two resources belong to the same security domain.
### URL

A Uniform Resource Locator (URL) identifies a resource on the Web.

```text
https://shop.example.com:443/products?id=123
│       │                │   │
│       │                │   └── Path & Query
│       │                └────── Port
│       └────────────────────── Host
└────────────────────────────── Scheme
```

### Origin

The Origin is the fundamental security principle of the Web. It is defined by the triple below:
Origin = Scheme + Host + Port
As a result, https://example.com/admin and https://example.com/forum are considered the same origin while https://example.com/ and https://forum.example.com/ are not.

### Site

While most security mechanisms leverage the origin, there are some that reason about "sites". A site is a bit harder to grasp technically, but informally it is defined as a registrable domain (often called eTLD+1). Note that this is essentially a domain, ignoring any subdomains.

As an example, shop.example.com and forum.example.com would not be considered same-origin, but they would be considered same-site.

## The Same-Origin Policy (SOP)

The Same-Origin Policy (SOP) is the fundamental security mechanism of the Web. It defines how resources, documents, and execution contexts originating from different origins may interact with one another. Its primary goal is to prevent websites from accessing sensitive information belonging to other websites. As the name suggests, it is defined based on Origins.
### What the SOP Prevents

To understand what the SOP is doing, it is easiest to imagine what we would be able to do if it did not exist. In such a scenario, a malicious website could read from and interact directly with any other website the user is logged in to.
Broadly speaking, the Same-Origin Policy restricts cross-origin reads.
Examples include:

- Accessing another page's DOM
- Reading cookies belonging to another origin
- Reading browser storage belonging to another origin
- Reading the response body of a cross-origin request
- Accessing the contents of a cross-origin iframe
Consequently, JavaScript executing in one origin cannot freely inspect or manipulate data belonging to another origin.
### What the SOP Allows

Cross-origin interactions are often necessary for the Web to function and are therefore allowed in certain situations.
Examples include:

- Loading images from another origin
- Loading stylesheets from another origin
- Loading JavaScript from another origin
- Embedding cross-origin iframes
- Navigating to another origin
- Submitting forms to another origin
The browser generally allows such interactions but limits what information can be read back by the initiating origin.
### What the SOP Protects

The browser routinely stores security-sensitive state on behalf of websites, including:

- Authentication cookies
- Session identifiers
- Local storage
- Form data
- User-specific content
### Limitations of the SOP

The SOP is not a complete isolation mechanism. It mainly governs reads. Whenever the browser sends a request to a website, it automatically attaches relevant credentials (* this has changed a bit in recent years but still relevant).
In particular:

- It does not prevent cross-origin requests from being sent.
- It does not prevent cross-origin resource loading.
- It does not prevent navigation between origins (* though it may interfere with automatic navigation).
- It does not prevent attacks resulting from vulnerabilities (XSS etc.).
- It does not guard cross-origin writes (CSRF etc.).

```mermaid
flowchart LR

SERVERA["evil.com Server"]

SERVERB["bank.com Server"]

subgraph Browser

    subgraph A["Origin A (evil.com)"]
        JS["JavaScript"]
    end

    subgraph B["Origin B (bank.com)"]
        DOM["DOM"]
        CK["Cookies"]
        LS["Local Storage"]
    end

    JS -. "Read DOM ❌" .-> DOM
    JS -. "Read Cookies ❌" .-> CK
    JS -. "Read Storage ❌" .-> LS

end

SERVERA --> A
SERVERB --> B

JS -->|"Request ✅"| SERVERB
```

### Cross-Origin Resource Sharing (CORS)

Many applications legitimately require sharing data across origins which, by default, is blocked by the SOP. Cross-Origin Resource Sharing (CORS) is a browser security mechanism that allows explicitly relaxing the Same-Origin Policy and allow access to selected origins. Note that this requires the server to be explicit about which origins should be able to access a resource.
CORS is implemented via headers that are set by the server and served together with the resource, which essentially contains a list of origins that are allowed to access the resource. CORS is then enforced by the browser, which means that it does not prevent a network request from reaching a server, but only the ability of the origin to read the data.

CORS can therefore be understood as an explicit exception mechanism for the Same-Origin Policy.

```mermaid
flowchart LR

SERVERB["Origin B Server<br/>api.bank.com"]

subgraph Browser

    subgraph A["Origin A (app.com)"]
        JS["JavaScript"]
    end

    CORS["CORS Check"]

end

JS -->|"Request ✅"| SERVERB

SERVERB -->|"Response + Access-Control-Allow-Origin: app.com"| CORS

CORS -->|"Read Response ✅"| JS
```

Imagine https://app.example runs fetch('https://api.example/data'). By default, the browser sends the request but withholds the response from app.example's script. If api.example responds with the header Access-Control-Allow-Origin: https://app.example the browser exposes the response. Note that any other origin is still blocked, since the origin will not match.

### Other Security Policies

Modern browsers have more security mechanisms that go beyond the SOP. Below is a list of the most relevant ones:

- Site Isolation: Content from different sites is placed into separate processes. This provides an additional layer of protection against browser vulnerabilities and side-channel attacks.
- Cookie Partitioning: Browser state such as cookies is no longer shared across all contexts. It is usually partitioned based on both the embedded origin and the top-level site, reducing cross-site tracking and improving privacy.
- SameSite Cookies: Cookies can be restricted such that they are only sent in same-site contexts. This reduces the ability of other sites to trigger authenticated requests on behalf of a user thus protecting against some attacks (e.g., CSRF).
- User Activation: Many actions require the user to interact with the site at least once (e.g., click).
- Subresource Integrity (SRI): Resources such as scripts can have integrity labels, i.e., hashes, attached to them that are enforced by the browser when loading the resource. This allows preventing supply chain attacks etc.
- Content Security Policy (CSP): While the SOP governs how origins can interact with each other and does not prevent code execution vulnerabilities, the CSP fills that gap. It is a second line of defence that defines ahead of time which scripts (or scripts from which sources) are allowed to execute thus mitigating XSS attacks. It has since evolved to other resource types being able to govern what resources a page may load and how they may be used, helping mitigate attacks such as XSS, clickjacking, and other forms of malicious content injection.

## Content Types & External Control

A webpage consists of a variety of different resources that ultimately produce content that is presented to the user. From a security perspective, it is important who controls what content.
### User-Controlled Content

Many modern websites allow users to contribute content to a site that is later displayed to other users.
Examples include:

- Posts / Messages
- Comments / Reviews
- Uploaded assets such as videos and images
User-controlled content may contain the following:

- Text
- Images
- Links
- Limited HTML formatting
To provide security to visitors of the site, users must not be able to control arbitrary content. They must not be able to control:

- JavaScript (this would be an XSS vulnerability)
- HTML/CSS (XSS, Clickjacking, Phishing etc.)
- SVG Images
- and other things depending on how they are used down the line.
### Third-Party Content

The website operator (server) is the "first party". Websites frequently incorporate content from external parties, which may also be served from different origins. Unlike user-controlled content, this content is directly integrated by the website operator themselves.
Examples include:

- Advertisements (e.g., Google Ads)
- Analytics services (e.g., Google Analytics)
- Social media widgets (e.g., Facebook Like Button)
- Embedded videos (e.g., embedded YouTube video)
- CDN-hosted resources
Third-party content can typically consist of any resource type, including JavaScript files that are executed in the context of the embedding website. As a result, third-party content is often significantly more powerful than user-controlled content and may execute code within the browser.

```mermaid
flowchart TB

subgraph DOM["DOM (shop.example)"]

    PROD["Product Description
    [shop.example]"]

    GA["Google Analytics
    [google-analytics.com]"]

    ADS["Google Ads
    [googlesyndication.com]"]

    subgraph IFR["iframe"]
        AD["Advertisement
        [ads.google.com]"]
    end

end

ADS -->|"Creates"| IFR
```

## Browser Agent Capabilities

Browser agents are a subset of automated browsers. Automated browsers are typically controlled via the WebDriver interface or the browser-specific interfaces like the Chrome DevTools Protocol (CDP). The former is a standardized interface exposed by all modern browsers for automation purposes. Generally, all browsers provide some interface.
Below, we outline what type of information we can get from a site that is visited by an automated browser that could serve as an input to a browser agent. Further, we outline what kind of actions are exposed by WebDriver and browser-specific interfaces that most likely map to the actions an agent can take.
One of the most common automation libraries is Playwright (Installation | Playwright) which allows using many different browsers (e.g., Chrome, Edge, Firefox, WebKit etc.).
### Agent Inputs

A browser agent may observe a webpage through a variety of interfaces:

- URLs and browser metadata
- DOM contents
- Accessibility Tree (which is derived from the DOM and CSS)
- Screenshots
- Rendered text
- Images and multimedia content
- Network responses
- Browser storage (cookies, local storage, etc.)
### Agent Actions

Browser automation frameworks typically allow agents to perform actions that resemble direct user interaction.
Examples include:

- Navigation
- Clicking elements
- Typing text
- Submitting forms
- Scrolling
- Opening or closing tabs
- Downloading files
- Uploading files
Of course, the agent can also bypass the standard user interface and directly send network requests or talk to MCP servers. This is, however, easily detectable and given that many sites do not want agentic activity agentic browsers stick to emulating regular user behaviour.
## Trust for Browser Agents

The introduction of the Browser Agent which acts as a proxy for the traditional user shifts the threat model of the Web drastically, in particular because it permits cross-origin information flow which would have traditionally been prevented by the SOP.
### Traditional Trust Models in the Browser

Current browser security mechanisms are primarily designed to protect websites from each other. The fundamental boundary is the origin, and most browser protections, including the SOP, CORS, Storage Isolation, and Site Isolation, are defined in terms of origins (or sometimes sites).
The browser does generally not reason about if content is trustworthy or not (though it sometimes reasons about integrity). Instead, it enforces boundaries that must explicitly be opted out of to allow sharing information across boundaries. As a result, a site may legitimately contain content from many different parties, including first-party content, some of which may be user-controlled, and third-party content which can be hosted on different origins.
### What the Agent Changes

The traditional security model is that content is consumed by a user. As a result, any information flow from one origin to another via the user (e.g., copy-paste) has direct implicit endorsement. Agents now introduce another actor that autonomously reasons about the content of a site and can access many different sites at once.
Resources that are isolated by the same-origin policy may now influence the context of the same agent.  As a result, origin-level security boundaries alone are insufficient for determining what information should influence agent behaviour. The main challenge for browser-agent security is therefore identifying and enforcing trust boundaries within a page that contains a mixture of content from different sources. Even worse, content types that were previously not an issue such as text or images, must now be considered potential security threats with respect to prompt injection attacks (PIA).
### Sources of Trust

- Origin: Where a resource was loaded from.
- Site: The broader site to which an origin belongs.
- Resource Type: Whether a resource is HTML, JavaScript, an image, an iframe, or another type of content.
- Content Controller: Who controls the content (e.g., website operator, third-party service, or user).
- DOM Structure: The position of content within the page and its relationship to other elements.
- Browser Policies: Security metadata such as CORS policies, CSP rules, or Subresource Integrity labels.
All these signals can be used to infer trust signals or implicit endorsements across parties. As an example, we may want to consider a third-party script with Subresource Integrity as trusted, since it was implicitly endorsed by the top-level origin.

### Browser Agents vs. Bot Detection

Browser agents are often discussed and treated the same as traditional web bots.
The difference between both is something that cannot easily be recognized programmatically: intent. A site may want to block automated bots that are scraping the site or trying to exploit vulnerabilities at scale (e.g., credential stuffing). Meanwhile, a user may legitimately try to use their browser agent to perform actions on the site. The automation technology is the same, the only difference is that one is acting on behalf of a user, while the other is acting with malicious intent.
We must assume that browser agents can always be recognized, such that a website that does not want agents to interact with their site, should ultimately be considered untrusted.

### A Same-Origin Policy for Browser Agents?

At a high-level, the Same-Origin Policy (SOP) governs information flow across websites as identified by their origins. More specifically, it, by default, isolates them completely with respect to reading data. Any data that should be exempt from this isolation must be declared explicitly by an origin.
As a result, an agent that would want to adhere to the SOP would have a context per origin, which can only aggregate information that is allowed to enter the context as per definition of the SOP. Naturally, this is very restrictive and would prevent many legitimate agent workflows. Consequently, browser-agent security mechanisms require ways of representing and governing explicit trust relationships and declassification decisions.

Note that the SOP does not guard request-level interactions between sites. "Write" access is instead implicitly governed by storage isolation (e.g., cookie partitioning), or explicitly governed by the server (e.g., the CSRF mitigations: CSRF Tokens and Double-Submit Cookies). As a result, the SOP is closely tied to the readers lattice of FIDES. For full security, an agent should not only adhere to the SOP, but also all other security policies implemented in modern browsers. Naturally, defining the agentic version of something like Site Isolation is non-trivial.
## Cross-Origin Actions

Roesner et al. introduce the term Cross-Origin Action Forgery which closely relates to the standard Web vulnerability Cross-Site Request Forgery (CSRF). Below, we outline what a traditional CSRF vulnerability is and how it is mitigated in practice.
### CSRF Attacks

Consider a user that is logged into their account on bank.com and is now visiting a malicious website evil.com. The malicious website can initiate a network request to the bank website as follows.

```html
<form action="https://bank.com/transfer" method="POST">
    <input type="hidden" name="recipient" value="attacker" />
    <input type="hidden" name="amount" value="1000" />
</form>

<script>
    document.forms[0].submit();
```



When the page loads, the network request that initiates a transaction is sent by the browser which automatically attaches the authentication cookie of the user (* this has changed in recent years but is still true in some cases). The bank server now receives a legitimate request from an authenticated user that requests a wire transfer to the attacker.
Note that this is separate from any scenario governed by the SOP as the attacker never reads any data from bank.com. The SOP does not govern such cross-origin writes. The issue in this scenario is that the legitimate request initiated by the user on bank.com and the malicious request initiated by the attacker on evil.com look the same.
Traditional CSRF therefore exploits the fact that browsers permit authenticated cross-origin requests even when the initiating site cannot access the corresponding data.
### CSRF Mitigations

There are two primary methods of mitigating CSRF attacks.
The first mitigation method essentially leverages the SOP. Hereby, the server issues a secret value to the user when visiting bank.com. This secret value is commonly stored in the DOM which is guarded by the SOP. As a result, there is no way for evil.com to obtain this secret value. Upon making a legitimate transfer on bank.com this secret value is attached to the request. Since the value cannot be obtained by evil.com the presence and correctness of this value allow differentiating which site initiated the request. This method is generally implemented via "CSRF Tokens" or "Double-Submit Cookies". The only difference between the two is how token correctness is checked.
The second mitigation restricts the scope of authentication cookies. By making a cookie a "SameSite" cookie, it will not be attached to requests to bank.com that are initiated by other sites.
### Cross-Origin Agent Actions

We can have a very similar scenario in the context of browser agents. Like before, the browser possesses authentication cookies for bank.com since the user is logged in. Imagine a scenario where the agent is browsing an online shop on behalf of the user. During this task, the agent encounters a prompt injection that instructs the agent to open bank.com and transfer funds to the attacker. Without additional security mechanisms this will succeed as the user is logged in.
In this scenario, the browser does not violate the SOP or any other browser security policy. Traditional CSRF mitigations also do not apply because the agent is interacting with bank.com as a legitimate user and can therefore obtain any CSRF tokens required by the site. This is less a traditional browser vulnerability and more a form of automated phishing or social engineering, where the prompt injection replaces the human attacker.
## References

- Security on the web | MDN
- Same-origin policy - Security | MDN
- User activation - Security | MDN
- All Web Security Academy topics | Web Security Academy - PortSwigger
- What is cross-site scripting (XSS) and how to prevent it? | Web Security Academy
- What is CSRF (Cross-site request forgery)? Tutorial & Examples | Web Security Academy
- What is CORS (cross-origin resource sharing)? Tutorial & Examples | Web Security Academy
- What is Clickjacking? Tutorial & Examples | Web Security Academy
- Installation | Playwright
- Chrome DevTools Protocol
- Roesner et al.: pdf
## Notes

- Edge Cases:
- Rehosting
- Browser Rendering
- Websites that leverage the canvas instead of the DOM.
