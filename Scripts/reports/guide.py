"""Prepare offline, text-only views of the repository's diagrams and privacy tables."""
import hashlib
import re

from collection import require


FILES = {"architecture": "Docs/security/SECURITY-ARCHITECTURE", "privacy": "PRIVACY"}
INPUTS = tuple(name + suffix for name in FILES.values() for suffix in (".md", ".en.md"))
NODE = re.compile(r"([A-Z])(?:\[([^\[\]]+)\])?")
ARROW = re.compile(r"\s+(?:-->(?:\|([^|]+)\|)?|-\.\s+(.+?)\s+\.->)\s+")


def graph(title, source):
    """Parse only the project’s flowchart subset. Never evaluate Mermaid or HTML."""
    lines = source.splitlines()
    require(lines and lines[0] == "flowchart LR", "expected a left-to-right data flow")
    labels, edges = {}, []
    for line in lines[1:]:
        line = line.strip()
        if not line:
            continue
        last, at, edge = None, 0, None
        while True:
            node = NODE.match(line, at)
            require(node, "unknown data flow node")
            key, label = node.groups()
            if label:
                require(labels.setdefault(key, label) == label, "conflicting node descriptions")
            if last:
                edges.append(dict(sender=last, receiver=key, label=edge[1] or edge[2] or "", control=edge[2] is not None))
            if node.end() == len(line):
                require(last, "node has no data flow")
                break
            edge = ARROW.match(line, node.end())
            require(edge, "unsupported data flow arrow")
            at, last = edge.end(), key
    require(edges and {v[k] for v in edges for k in ("sender", "receiver")} == set(labels),
            "incomplete diagram labels")
    return dict(title=title, mermaid=source, labels=labels, edges=edges)


def plain(text):
    # Link destinations remain in the archived sources, never in the offline
    # view's DOM. These labels and all diagram strings go through textContent.
    return re.sub(r"\[([^]]+)\]\([^)]+\)", r"\1", text).replace("`", "").replace("**", "").strip()


def privacy(text):
    parts = re.split(r"(?m)^#{2,3} (.+)$", text)
    intro = plain(parts[0].strip().split("\n\n")[-1])
    sections = []
    for title, body in zip(parts[1::2], parts[2::2]):
        blocks = []
        for paragraph in re.split(r"\n\s*\n", body.strip()):
            if not paragraph.startswith("|"):
                blocks.append({"text": plain(paragraph)})
                continue
            tab = [[plain(c) for c in line.strip("|").split("|")] for line in paragraph.splitlines()]
            require(len(tab) >= 3 and all(len(r) == 3 and all(r) for r in tab)
                    and all(re.fullmatch(r":?-{3,}:?", c) for c in tab[1]), "unexpected privacy table")
            blocks.append(dict(headers=tab[0], rows=tab[2:]))
        sections.append(dict(title=plain(title), blocks=blocks))
    require(intro and sections, "empty privacy policy")
    return dict(intro=intro, sections=sections)


def compile_guides(raw, inventory):
    require(set(raw) == set(INPUTS) and all(hashlib.sha256(raw[name].encode()).hexdigest() ==
            inventory[name]["sha256"] for name in INPUTS), "the archived privacy or architecture source changed")
    views = {}
    for lang, suffix in (("ru", ".md"), ("en", ".en.md")):
        source = raw[FILES["architecture"] + suffix]
        diagrams = re.findall(r"(?ms)^## ([^\n]+)\n\s*```mermaid\n(.*?)\n```", source)
        require(len(diagrams) == source.count("```mermaid") == 7, "expected seven connection diagrams")
        views[lang] = dict(paths=[graph(title, body) for title, body in diagrams],
                           privacy=privacy(raw[FILES["privacy"] + suffix]))

    def structure(view):
        layout = [[(e["sender"], e["receiver"], e["control"]) for e in p["edges"]] for p in view["paths"]]
        return layout, [[len(b.get("rows", [])) for b in s["blocks"]] for s in view["privacy"]["sections"]]

    require(structure(views["en"]) == structure(views["ru"]), "language versions describe different data flows")
    return views
