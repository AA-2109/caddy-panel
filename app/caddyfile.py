"""Lossless-enough Caddyfile parser and serializer.

The structured editor must never silently destroy configuration it
does not understand.  Every parsed node therefore keeps its exact
raw source text.  When a structured edit is applied, unchanged nodes
serialize from that raw text verbatim (comments, odd spacing,
unknown/plugin directives, placeholders); only nodes the user
actually changed -- and their ancestors' header lines -- are
regenerated, with tab indentation.
"""
import re
from dataclasses import dataclass, field

_NAME_RE = re.compile(r"^[@A-Za-z0-9_][A-Za-z0-9_.\-]*$")
_MAX_NODES = 5000
_MAX_DEPTH = 12


class ParseError(ValueError):
    """Structurally invalid Caddyfile text, with source location.

    ``line``/``column`` are 1-based where known, so the UI can point
    at the offending line instead of just declaring the error.
    """

    def __init__(self, message, line=None, column=None):
        self.message = message
        self.line = line
        self.column = column
        location = f"line {line}: " if line else ""
        super().__init__(location + message)

    def to_dict(self):
        return {"line": self.line, "column": self.column,
                "message": self.message}


@dataclass
class Node:
    id: str
    kind: str  # document|global|site|snippet|directive|matcher|trivia
    name: str = ""
    header: str = ""
    args: list = field(default_factory=list)
    children: list = field(default_factory=list)
    raw: str = ""
    comment: str = ""
    block: bool = False
    opaque: bool = False
    line_no: int = 0
    depth: int = 0

    def signature(self):
        return (self.kind, self.name, self.header, tuple(self.args),
                self.comment, self.block)

    def to_dict(self):
        return {
            "id": self.id,
            "kind": self.kind,
            "name": self.name,
            "header": self.header,
            "args": list(self.args),
            "comment": self.comment,
            "block": self.block,
            "opaque": self.opaque,
            "line": self.line_no,
            "text": self.raw.rstrip("\n") if self.kind == "trivia" else "",
            "children": [child.to_dict() for child in self.children],
        }

    def walk(self):
        yield self
        for child in self.children:
            yield from child.walk()


def _split_comment(line):
    """Split a line into (code, comment) respecting quotes."""
    quote = None
    i = 0
    while i < len(line):
        ch = line[i]
        if quote:
            if ch == "\\" and quote == '"':
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in ('"', "`"):
            quote = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i].rstrip(), line[i:].rstrip("\n")
        i += 1
    return line.rstrip("\n"), ""


def tokenize(code):
    """Split Caddyfile code into tokens, preserving quoted tokens."""
    tokens = []
    i = 0
    while i < len(code):
        while i < len(code) and code[i] in " \t":
            i += 1
        if i >= len(code):
            break
        start = i
        if code[i] in ('"', "`"):
            quote = code[i]
            i += 1
            while i < len(code):
                if code[i] == "\\" and quote == '"':
                    i += 2
                    continue
                if code[i] == quote:
                    i += 1
                    break
                i += 1
            tokens.append(code[start:i])
        else:
            while i < len(code) and code[i] not in " \t":
                i += 1
            tokens.append(code[start:i])
    return tokens


def _quote_arg(arg):
    if arg == "":
        return '""'
    if any(ch in arg for ch in ' \t#') and not (
            len(arg) >= 2 and arg[0] in '"`' and arg[-1] == arg[0]):
        return '"' + arg.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return arg


class _Parser:
    def __init__(self, text):
        self.text = text
        self.lines = text.splitlines(True)
        self.pos = 0
        self.counter = 0

    def _id(self):
        self.counter += 1
        return f"n{self.counter}"

    def parse(self):
        children, closed, _leftover = self._parse_children(
            depth=0, top=True)
        # A closing brace at top level raises immediately in
        # _parse_children (first structural error, at its own
        # line), so `closed` is never True here.
        doc = Node(id="root", kind="document", children=children,
                   raw=self.text, depth=-1)
        return Document(doc, self.text)

    def _parse_children(self, depth, top=False):
        """Parse sibling nodes until a closing brace or EOF.

        Returns (nodes, closed, leftover): leftover is a list of
        (line, column) for extra closing braces on the closing
        line beyond the first (e.g. ``}}``), which belong to
        ancestor blocks; the caller consumes one per level and an
        unmatched one at top level is an error at its own
        position, not a downstream "unclosed block".
        """
        nodes = []
        while self.pos < len(self.lines):
            raw_line = self.lines[self.pos]
            line_no = self.pos + 1
            code, comment = _split_comment(raw_line)
            stripped = code.strip()
            if not stripped:
                nodes.append(Node(
                    id=self._id(), kind="trivia", raw=raw_line,
                    line_no=line_no, depth=depth))
                self.pos += 1
                continue
            if stripped.startswith("}"):
                closes = []
                i = code.index("}")
                while i < len(code) and code[i] in "} \t":
                    if code[i] == "}":
                        closes.append((line_no, i + 1))
                    i += 1
                if code[i:].strip():
                    raise ParseError(
                        "unexpected content after closing brace '}'",
                        line=line_no, column=i + 1)
                self.pos += 1
                if top:
                    line, column = closes[0]
                    raise ParseError(
                        "unmatched closing brace '}'",
                        line=line, column=column)
                return nodes, True, closes[1:]
            tokens = tokenize(stripped)
            has_block = bool(tokens) and tokens[-1] == "{"
            # Heredocs and line continuations are kept opaque: the
            # raw text is preserved and the structured editor shows
            # the directive but does not try to model its innards.
            opaque = ("<<" in stripped or stripped.endswith("\\"))
            self.pos += 1
            raw = raw_line
            if opaque:
                marker = None
                match = re.search(r"<<-?\s*([A-Za-z0-9_]+)", stripped)
                if match:
                    marker = match.group(1)
                while self.pos < len(self.lines):
                    raw += self.lines[self.pos]
                    done = (marker and
                            self.lines[self.pos].strip() == marker) or \
                        (not marker and
                         not self.lines[self.pos].rstrip().endswith("\\"))
                    self.pos += 1
                    if done:
                        break
            if has_block and not opaque:
                header_tokens = tokens[:-1]
                header = " ".join(header_tokens)
                if top and not header_tokens:
                    kind, name = "global", ""
                elif top and len(header_tokens) == 1 and \
                        header_tokens[0].startswith("(") and \
                        header_tokens[0].endswith(")"):
                    kind, name = "snippet", header_tokens[0][1:-1]
                elif top:
                    kind, name = "site", ""
                elif header_tokens and header_tokens[0].startswith("@"):
                    kind, name = "matcher", header_tokens[0]
                else:
                    kind = "directive"
                    name = header_tokens[0] if header_tokens else ""
                args = header_tokens[1:] if kind in (
                    "directive", "matcher") else []
                children, closed, leftover = self._parse_children(
                    depth + 1)
                if not closed:
                    raise ParseError(
                        "unclosed block (missing closing '}')",
                        line=line_no,
                        column=code.rfind("{") + 1 or None)
                # Reconstruct exact raw: header line + children raw +
                # closing brace line.  Children raw concatenates to
                # the original interior; the closing line is the one
                # just consumed.
                closing = self.lines[self.pos - 1] if self.pos else "}\n"
                raw = raw_line + "".join(c.raw for c in children) + closing
                nodes.append(Node(
                    id=self._id(), kind=kind, name=name, header=header,
                    args=args, children=children, raw=raw,
                    comment=comment, block=True, line_no=line_no,
                    depth=depth))
                if leftover:
                    # Extra closing braces on the closing line
                    # (e.g. `}}`): the first closes this block,
                    # the rest belong to ancestors.  At top level
                    # the next one is unmatched - report it at
                    # its own line/column.
                    if top:
                        line, column = leftover[0]
                        raise ParseError(
                            "unmatched closing brace '}'",
                            line=line, column=column)
                    return nodes, True, leftover[1:]
            else:
                name = tokens[0] if tokens else ""
                kind = "matcher" if name.startswith("@") else "directive"
                if top and not name.startswith("@"):
                    # A bare top-level line is usually a site address
                    # without braces or a stray directive; keep it as
                    # a directive node so it round-trips and can be
                    # edited/removed in the structured editor.
                    kind = "directive"
                nodes.append(Node(
                    id=self._id(), kind=kind, name=name,
                    args=tokens[1:], raw=raw, comment=comment,
                    opaque=opaque, line_no=line_no, depth=depth))
        return nodes, False, []


class Document:
    def __init__(self, root, text):
        self.root = root
        self.text = text

    def serialize(self):
        return self.text

    def to_dict(self):
        return self.root.to_dict()

    # --- summaries ----------------------------------------------------
    def global_options(self):
        for child in self.root.children:
            if child.kind == "global":
                return [c for c in child.children
                        if c.kind in ("directive", "matcher")]
        return []

    def snippets(self):
        return [c for c in self.root.children if c.kind == "snippet"]

    def sites(self):
        result = []
        for child in self.root.children:
            if child.kind != "site":
                continue
            directives = [n for n in child.walk()
                          if n.kind in ("directive", "matcher")
                          and n is not child]
            upstreams = []
            for node in directives:
                if node.name == "reverse_proxy":
                    upstreams.extend(
                        a for a in node.args
                        if not a.startswith(("@", "/")))
            result.append({
                "id": child.id,
                "addresses": [a.strip() for a in
                              re.split(r"[,\s]+", child.header) if a.strip()],
                "header": child.header,
                "directives": [d.name for d in directives],
                "upstreams": upstreams,
                "node": child,
            })
        return result

    def validate_errors(self):
        """Structural validation as [{line, column, message}]."""
        errors = []
        globals_seen = 0
        for index, child in enumerate(self.root.children):
            if child.kind == "global":
                globals_seen += 1
                if index != 0 and any(
                        c.kind != "trivia"
                        for c in self.root.children[:index]):
                    errors.append({
                        "line": child.line_no, "column": None,
                        "message": "global options block must be "
                                   "the first block"})
            if child.kind == "site" and not child.header.strip():
                errors.append({
                    "line": child.line_no, "column": None,
                    "message": "site block has no address"})
        if globals_seen > 1:
            second = [c for c in self.root.children
                      if c.kind == "global"][1]
            errors.append({
                "line": second.line_no, "column": None,
                "message": "only one global options block is allowed"})
        for node in self.root.walk():
            if node.kind in ("directive", "matcher") and node.name and \
                    not _NAME_RE.match(node.name):
                errors.append({
                    "line": node.line_no, "column": None,
                    "message": f"invalid directive name {node.name!r}"})
        return errors

    def validate(self):
        """Structural validation used when no caddy binary exists."""
        return [
            (f"line {e['line']}: " if e["line"] else "") + e["message"]
            for e in self.validate_errors()]

def parse(text):
    if not isinstance(text, str):
        raise ParseError("configuration must be text")
    return _Parser(text).parse()


def _serialize_node(node, depth):
    indent = "\t" * depth
    if node.kind == "trivia":
        text = node.raw if node.raw else ""
        return text if text.endswith("\n") or not text else text + "\n"
    comment = f" {node.comment}" if node.comment else ""
    if node.kind == "global":
        head = "{"
    elif node.kind == "snippet":
        head = f"({node.name}) {{"
    elif node.kind == "site":
        head = f"{node.header} {{"
    else:
        parts = [node.name] + [_quote_arg(a) for a in node.args]
        head = " ".join(p for p in parts if p)
        if node.block or node.children:
            head += " {"
    if node.block or node.children or node.kind in (
            "global", "site", "snippet"):
        body = "".join(_serialize_node(c, depth + 1)
                       for c in node.children)
        return f"{indent}{head}{comment}\n{body}{indent}}}\n"
    return f"{indent}{head}{comment}\n"


def _validate_model(node, depth, counter):
    if not isinstance(node, dict):
        raise ParseError("structured model nodes must be objects")
    counter[0] += 1
    if counter[0] > _MAX_NODES:
        raise ParseError("structured model is too large")
    if depth > _MAX_DEPTH:
        raise ParseError("structured model is nested too deeply")
    kind = node.get("kind")
    if kind not in ("document", "global", "site", "snippet",
                    "directive", "matcher", "trivia"):
        raise ParseError(f"unknown node kind {kind!r}")
    for field_name in ("name", "header", "comment", "text"):
        value = node.get(field_name, "")
        if not isinstance(value, str) or "\n" in value or "\r" in value:
            raise ParseError(f"invalid {field_name} in structured model")
    if kind in ("directive", "matcher"):
        if not _NAME_RE.match(node.get("name", "")):
            raise ParseError(
                f"invalid directive name {node.get('name')!r}")
    if kind == "site" and not node.get("header", "").strip():
        raise ParseError("site block needs at least one address")
    if kind == "site" and ("{" in node.get("header", "")
                           or "}" in node.get("header", "")):
        raise ParseError("site header must not contain braces")
    args = node.get("args", [])
    if not isinstance(args, list) or any(
            not isinstance(a, str) or "\n" in a for a in args):
        raise ParseError("directive args must be a list of strings")
    children = node.get("children", [])
    if not isinstance(children, list):
        raise ParseError("node children must be a list")
    for child in children:
        _validate_model(child, depth + 1, counter)


def apply_model(original_text, model):
    """Apply a structured-editor model to the original text.

    Nodes whose signature, children, order, and depth are unchanged
    keep their exact raw source.  Everything else is regenerated.
    Returns the new Caddyfile text.
    """
    document = parse(original_text)
    if not isinstance(model, dict) or model.get("kind") != "document":
        raise ParseError("structured model must be a document")
    _validate_model(model, 0, [0])
    originals = {node.id: node for node in document.root.walk()}

    def build(model_node, depth):
        """Return (text, unchanged, node) for one model node."""
        children_results = [build(c, depth + 1)
                            for c in model_node.get("children", [])]
        original = originals.get(model_node.get("id"))
        candidate = Node(
            id=model_node.get("id") or "",
            kind=model_node["kind"],
            name=model_node.get("name", ""),
            header=model_node.get("header", ""),
            args=list(model_node.get("args", [])),
            comment=model_node.get("comment", ""),
            block=bool(model_node.get("block") or children_results),
            children=[r[2] for r in children_results],
            raw=model_node.get("text", ""),
            depth=depth,
        )
        if model_node["kind"] == "trivia":
            text = model_node.get("text", "")
            if not text and original is not None and \
                    not original.raw.strip():
                # Blank line: the model text is empty, keep the
                # original raw blank line verbatim.
                return original.raw, True, original
            if text and not text.endswith("\n"):
                text += "\n"
            unchanged = bool(original and original.raw == text)
            candidate.raw = text
            return text, unchanged, candidate
        if original is not None and original.depth == depth and \
                original.signature() == candidate.signature() and \
                [c.id for c in original.children] == \
                [c.get("id") for c in model_node.get("children", [])] and \
                all(r[1] for r in children_results):
            return original.raw, True, original
        # Regenerate this node, but keep unchanged children's raw
        # text by splicing their built text in place of a fresh
        # serialization of each child.
        indent = "\t" * depth
        comment = f" {candidate.comment}" if candidate.comment else ""
        if candidate.kind == "global":
            head = "{"
        elif candidate.kind == "snippet":
            head = f"({candidate.name}) {{"
        elif candidate.kind == "site":
            head = f"{candidate.header} {{"
        else:
            parts = [candidate.name] + \
                [_quote_arg(a) for a in candidate.args]
            head = " ".join(p for p in parts if p)
            if candidate.block:
                head += " {"
        if candidate.block or candidate.kind in (
                "global", "site", "snippet"):
            body = "".join(r[0] for r in children_results)
            text = f"{indent}{head}{comment}\n{body}{indent}}}\n"
        else:
            text = f"{indent}{head}{comment}\n"
        return text, False, candidate

    results = [build(c, 0) for c in model.get("children", [])]
    if all(r[1] for r in results) and \
            [c.id for c in document.root.children] == \
            [c.get("id") for c in model.get("children", [])]:
        return original_text
    return "".join(r[0] for r in results)
