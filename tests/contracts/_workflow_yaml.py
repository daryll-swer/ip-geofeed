"""Read the narrow YAML 1.2 subset used by the workflow contracts."""

from collections.abc import Iterable
from typing import cast

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError
from ruamel.yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode
from ruamel.yaml.tokens import AliasToken, AnchorToken, DirectiveToken, TagToken

type Value = str | bool | int | list[Value] | Fields | None
type Fields = dict[str, Value]

TAG = "tag:yaml.org,2002:"
LEGACY_BOOLEANS = {"y", "n", "yes", "no", "on", "off"}


def _scalar(node: ScalarNode) -> Value:
    text: str = node.value
    match node.tag:
        case "tag:yaml.org,2002:str":
            if node.style is None and text.lower() in LEGACY_BOOLEANS:
                raise AssertionError("YAML ambiguous plain scalar")
            return text
        case "tag:yaml.org,2002:bool" if text in {"true", "false"}:
            return text == "true"
        case "tag:yaml.org,2002:int" if text == "0" or (
            text.isascii() and text.isdecimal() and not text.startswith("0") and len(text) <= 9
        ):
            return int(text)
        case "tag:yaml.org,2002:null" if text in {"", "null"}:
            return None
        case _:
            raise AssertionError("YAML unsupported or non-canonical scalar")


def _mapping(node: MappingNode, *, root: bool = False) -> Fields:
    result: Fields = {}
    for key, value in cast("list[tuple[Node, Node]]", node.value):
        if not isinstance(key, ScalarNode):
            raise AssertionError("YAML mapping keys must be strings")
        name: str = key.value
        if name == "<<":
            raise AssertionError("YAML merge keys are forbidden")
        if key.tag != TAG + "str":
            raise AssertionError("YAML mapping keys must be strings")
        # `on` is the required GitHub trigger key, not a YAML 1.1 boolean.
        if not (root and name == "on"):
            _scalar(key)
        if name in result:
            raise AssertionError("YAML duplicate mapping key")
        result[name] = _value(value)
    return result


def _value(node: Node) -> Value:
    if isinstance(node, ScalarNode):
        return _scalar(node)
    if isinstance(node, MappingNode) and node.tag == TAG + "map":
        return _mapping(node)
    if isinstance(node, SequenceNode) and node.tag == TAG + "seq":
        return [_value(item) for item in cast("list[Node]", node.value)]
    raise AssertionError("YAML unsupported node")


def parse_workflow(source: str) -> Fields:
    # Inspect syntax before composing: anchors/tags could disappear from the
    # resulting tree. Compose resolves types without running YAML constructors.
    yaml = YAML(typ="safe", pure=True)
    yaml.version = (1, 2)
    try:
        tokens: Iterable[object] = yaml.scan(source)
        for token in tokens:
            if isinstance(token, (AliasToken, AnchorToken, DirectiveToken, TagToken)):
                raise AssertionError("YAML aliases, anchors, directives and tags are forbidden")
        root: object = yaml.compose(source)
    except YAMLError, RecursionError:
        # Parser diagnostics can quote input; do not include that text.
        raise AssertionError("YAML requires one well-formed document") from None
    if not isinstance(root, MappingNode) or root.tag != TAG + "map":
        raise AssertionError("YAML workflow must be a mapping")
    return _mapping(root, root=True)
