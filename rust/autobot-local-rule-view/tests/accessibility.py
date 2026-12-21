#!/usr/bin/env python3
"""Check accessibility semantics in the review CLI's generated HTML fixtures."""

import re
import sys
from html.parser import HTMLParser
from pathlib import Path


class Node:
    def __init__(self, tag, attrs=(), parent=None):
        self.tag = tag
        self.attrs = dict(attrs)
        self.parent = parent
        self.children = []

    def descendants(self):
        for child in self.children:
            if isinstance(child, Node):
                yield child
                yield from child.descendants()

    def text(self):
        if self.attrs.get("aria-hidden") == "true" or "hidden" in self.attrs:
            return ""
        return " ".join(
            child.text() if isinstance(child, Node) else child for child in self.children
        )


class Document(HTMLParser):
    VOID = {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }

    def __init__(self, html):
        super().__init__(convert_charrefs=True)
        self.root = Node("document")
        self.current = self.root
        self.feed(html)
        self.close()
        assert self.current is self.root, "unclosed element: " + self.current.tag

    def handle_starttag(self, tag, attrs):
        assert len(dict(attrs)) == len(attrs), "duplicate attributes"
        node = Node(tag, attrs, self.current)
        self.current.children.append(node)
        if tag not in self.VOID:
            self.current = node

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in self.VOID:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        assert self.current.tag == tag, f"unexpected closing {tag} inside {self.current.tag}"
        assert self.current.parent is not None, "unexpected closing tag at document root"
        self.current = self.current.parent

    def handle_data(self, data):
        self.current.children.append(data)


def text(node):
    return " ".join(node.text().split())


def check(path, kind):
    doc = Document(path.read_text(encoding="utf-8"))
    nodes = list(doc.root.descendants())
    ids = {}
    for node in nodes:
        if "id" in node.attrs:
            ident = node.attrs["id"]
            assert ident and ident not in ids, f"duplicate or empty id: {ident}"
            ids[ident] = node

    def tagged(tag):
        return [node for node in nodes if node.tag == tag]

    def visible(node):
        while node:
            if "hidden" in node.attrs or node.attrs.get("aria-hidden") == "true":
                return False
            node = node.parent
        return True

    def named(node):
        labelled = node.attrs.get("aria-labelledby", "").split()
        if labelled:
            assert all(ref in ids and visible(ids[ref]) for ref in labelled), (
                "broken or hidden label"
            )
            return " ".join(text(ids[ref]) for ref in labelled)
        return node.attrs.get("aria-label", "").strip() or text(node)

    assert len(tagged("html")) == 1 and tagged("html")[0].attrs.get("lang"), (
        "missing document language"
    )
    assert len(tagged("title")) == 1 and text(tagged("title")[0]), "missing title"
    for tag in ("header", "main", "footer"):
        assert len(tagged(tag)) == 1 and visible(tagged(tag)[0]), f"missing {tag} landmark"
    assert len(tagged("h1")) == 1 and visible(tagged("h1")[0]) and text(tagged("h1")[0]), (
        "missing main heading"
    )
    for node in nodes:
        for attr in ("aria-labelledby", "aria-controls", "aria-describedby"):
            for ref in node.attrs.get(attr, "").split():
                assert ref in ids and visible(ids[ref]), f"broken or hidden {attr}: {ref}"
        if node.tag == "a":
            href = node.attrs.get("href", "")
            assert href.startswith("#") and href[1:] in ids and visible(ids[href[1:]]), (
                f"broken link: {href}"
            )
            assert visible(node) and named(node), "unnamed or hidden link"
        if node.tag == "section" and "aria-labelledby" in node.attrs:
            assert named(node), "unnamed section"

    links = tagged("a")
    inputs = tagged("input")
    details = tagged("details")
    if kind == "queue":
        assert len(links) == 1 and "skip" in named(links[0]).lower(), "missing skip link"
        target = ids[links[0].attrs["href"][1:]]
        assert target.tag.startswith("h") and target.attrs.get("tabindex") == "-1", (
            "skip target must be focusable heading"
        )
        assert nodes.index(links[0]) < nodes.index(details[0]) < nodes.index(target), (
            "skip target/order incorrect"
        )
        assert len(inputs) == 1 and inputs[0].attrs.get("type") == "checkbox", (
            "missing repeated filter"
        )
        control = inputs[0]
        label = control.parent
        assert (
            label is not None
            and label.tag == "label"
            and visible(label)
            and re.search(r"Repeated only\s*\(1\)", text(label))
        ), "unnamed repeated filter"
        controlled = ids.get(control.attrs.get("aria-controls"))
        assert controlled and all(row in list(controlled.descendants()) for row in details), (
            "filter does not reference cluster list"
        )
        assert nodes.index(links[0]) < nodes.index(control) < nodes.index(details[0]), (
            "unexpected control order"
        )
        assert len(details) == 2, "fixture must contain repeated and single clusters"
        expected = [("Cluster 01", "High", "2 events"), ("Cluster 02", "Medium", "1 event")]
        for row, (cluster, severity, count) in zip(details, expected):
            assert visible(row) and "open" not in row.attrs, (
                "disclosure must start closed and visible"
            )
            summaries = [
                child
                for child in row.children
                if isinstance(child, Node) and child.tag == "summary"
            ]
            assert len(summaries) == 1 and visible(summaries[0]), "missing visible disclosure label"
            label = named(summaries[0])
            assert re.search(rf"{cluster}.*Source severity:\s*{severity}.*{count}", label), (
                f"incomplete or out-of-order disclosure label: {label}"
            )
    else:
        assert not links and not inputs and not details, f"unexpected controls in {kind}"
        if kind == "empty":
            assert "No events on this page." in text(tagged("main")[0]), (
                "missing empty-state message"
            )
        else:
            assert "Matched events by source severity" in text(tagged("main")[0]), (
                "missing severity distribution"
            )


if __name__ == "__main__":
    assert len(sys.argv) == 4, "expected summary, queue and empty HTML paths"
    for filename, kind in zip(sys.argv[1:], ("summary", "queue", "empty")):
        try:
            check(Path(filename), kind)
        except AssertionError as error:
            raise AssertionError(f"{kind}: {error}") from error
