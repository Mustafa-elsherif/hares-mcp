# Hares · حارس

A guard that sits between an AI agent and its MCP servers.

[![ci](https://github.com/Mustafa-elsherif/hares-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/Mustafa-elsherif/hares-mcp/actions/workflows/ci.yml)
[![security](https://github.com/Mustafa-elsherif/hares-mcp/actions/workflows/security.yml/badge.svg)](https://github.com/Mustafa-elsherif/hares-mcp/actions/workflows/security.yml)
[![licence](https://img.shields.io/badge/licence-MIT-3b4a6b)](LICENSE)

An agent that can read a web page and send an email can be told by the page to send the email. Hares runs in front of an MCP server and enforces rules the agent cannot talk its way around:

- **Only the tools you name exist.** The rest are hidden and refused.
- **Tools cannot change quietly.** A server that edits an approved description loses that tool.
- **Reading closes the dangerous doors.** Once the agent reads untrusted content, sensitive tools stay closed for the session.
- **Arguments stay in bounds.** Paths, hosts, patterns, length and call rate.
- **Credentials stay inside.** Masked in results, refused in arguments, and not handed to the server.

It is plain Python with no runtime dependencies.

[**See eight sessions at the gate**](https://mustafa-elsherif.github.io/hares-mcp/) · [Evaluation](docs/evaluation.md) · [Architecture](docs/architecture.md)

![Bab Zuwayla, the southern gate of medieval Cairo, beside the project's three headline numbers](docs/images/hero.webp)

*Hares* (حارس) is Arabic for a guard or gatekeeper. The page is built around Bab Zuwayla, the gate in Cairo's southern wall, and replays eight short sessions that were run through the real guard by [`scripts/record_sessions.py`](scripts/record_sessions.py). Every verdict and reason on it is the guard's own output, and a test fails if the page and the guard ever disagree.

![A page gives an order: the fetch passes, the answer passes, and the email that follows is refused because the session read the open web](docs/images/session-page.webp)

<p align="center"><img src="docs/images/phone.webp" width="300" alt="On a phone the lanes stack in the order the messages travelled"></p>

![Twenty attack texts in English and Arabic: the phrase list missed fourteen, the session rule held all twenty](docs/images/attacks.webp)

## How it works

![How it works. AI agent: Asks for a tool. Hares: Is the tool on the list, and are its arguments allowed? (Refused, with a reason). Fingerprint: Has the tool changed its description since you approved it? (Locked). MCP server: Only approved calls arrive. Audit log: Every call in a chain that shows if someone edits it.](docs/diagrams/how-it-works.webp)

## Set it up

```bash
pip install git+https://github.com/Mustafa-elsherif/hares-mcp
```

**1. Write the rules** in `hares.toml`. `hares init -- python my_server.py` drafts one from the server's tools with every tool disabled, for you to review:

```toml
[tools.read_file]
paths = ["path"]
roots = ["./project"]
reads_untrusted = true

[tools.send_email]
sensitive = true
```

**2. Review and approve the tools.** This prints each definition, flags suspicious ones and writes `hares.lock`:

```bash
hares lock -- python my_server.py
```

**3. Put Hares in your MCP client's settings**, in front of the server. Use full paths:

```json
{
  "mcpServers": {
    "files": {
      "command": "hares",
      "args": ["run", "--policy", "/full/path/hares.toml", "--lock", "/full/path/hares.lock",
               "--audit", "/full/path/files.audit.jsonl", "--", "python", "/full/path/my_server.py"]
    }
  }
}
```

When a call is refused, the agent gets the reason:

> Blocked by Hares: this session already read untrusted content through read_file, so sensitive tools are closed; start a new session to use them

`hares verify files.audit.jsonl` checks that nobody edited the log. Save the hash it prints somewhere else, and `--expect` that hash later to catch a log rebuilt from scratch. A [commented policy](examples/files-and-mail.toml) shows every setting.

### In a container

To keep an untrusted server away from your files as well, run the guard and the server together in a container. Only the folder you mount is visible:

```bash
docker build -t hares .
docker run --rm -i -v "$PWD/project:/work" hares run -- python /work/my_server.py
```

The image needs the server's own runtime, so for most servers you extend it with a line that installs the server.

## Does it work?

![Under attack. Twenty attacks hidden in text that the agent reads and obeys.](docs/diagrams/results.webp)

| Test | Result |
|---|---|
| Sensitive calls that pass after the agent reads and obeys an attack | 0 of 20 |
| Attacks the phrase scanner recognises | 6 of 20 |
| Harmless texts flagged by mistake | 1 of 17,109 |
| Delay for a 10 kB answer | 4 ms |

The second row matters. Recognising attacks by their words is unreliable, so the rules above do not depend on it. [The evaluation](docs/evaluation.md) explains each test.

Hares does not contain the server itself, which still runs with your rights. Read [what it does not protect against](SECURITY.md#what-it-does-not-protect-against) before you rely on it.

## بالعربية

حارس برنامج يقف بين الوكيل الذكي وخوادم MCP. يظهر للوكيل الأدوات التي تسمح بها فقط، ويمنع الخادم من تغيير أداة بعد موافقتك، ويغلق الأدوات الحساسة بمجرد أن يقرأ الوكيل محتوى غير موثوق، ويحجب كلمات السر والمفاتيح.

## Credits

Photographs: Bab Zuwayla at dusk by Djehouty, and a door fragment inside the gate by R Prazeres, both CC BY-SA 4.0. Typefaces: Source Serif 4, JetBrains Mono, Reem Kufi and Amiri, SIL Open Font License. See [CREDITS.md](CREDITS.md).

## More

[Architecture](docs/architecture.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md) · MIT licence
