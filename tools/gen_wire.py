"""Writes src/gen/wire.blood and src/gen/keys.blood from a reliquary checkout.

    python tools/gen_wire.py RELIQUARY_DIR

reliquary's generated Rust holds each message's field numbers, which change with every game version.
Only the messages and fields named in MESSAGES are written. A field that's gone, or changed its
type, is an error.
"""
import re
import sys
from pathlib import Path

# Message -> fields. "Name?" keeps whether a message field was there at all
MESSAGES = {
    "RelicAffix": ["affix_id", "cnt", "step"],
    "Relic": ["tid", "main_affix_id", "level", "sub_affix_list", "reforge_sub_affix_list",
              "preview_sub_affix_list", "equip_avatar_id", "is_protected", "is_discarded", "unique_id"],
    "BoxRelic": ["tid", "main_affix_id", "level", "sub_affix_list"],
    "Equipment": ["tid", "level", "promotion", "rank", "equip_avatar_id", "is_protected", "unique_id"],
    "Material": ["tid", "num"],
    "Avatar": ["base_avatar_id", "level", "promotion"],
    "AvatarPathSkillTree": ["point_id", "level"],
    "AvatarPathData": ["avatar_id", "rank", "avatar_path_skill_tree", "ExRankList", "skilltree_version"],
    "AvatarSync": ["avatar_list", "avatar_path_data_info_list"],
    "PlayerBasicInfo": ["oneric_shard_count", "stellar_jade_count"],
    "Item": ["item_id"],
    "GachaItem": ["gacha_item"],
    "GachaInfo": ["gacha_id", "begin_time", "end_time", "prize_item_list"],
    "PlayerGetTokenScRsp": ["uid", "secret_key_seed"],
    "PlayerLoginScRsp": ["basic_info"],
    "GetBagScRsp": ["relic_list", "equipment_list", "material_list"],
    "GetAvatarDataScRsp": ["avatar_list", "avatar_path_data_info_list"],
    "PlayerSyncScNotify": ["relic_list", "equipment_list", "material_list", "basic_info?",
                           "del_relic_list", "del_equipment_list", "avatar_sync"],
    "SetAvatarEnhancedIdScRsp": ["growth_avatar_id", "skilltree_version"],
    "GetGachaInfoScRsp": ["gacha_info_list"],
    "DoGachaScRsp": ["retcode", "gacha_id", "next_gacha_random", "gacha_item_list"],
    "GetAuthkeyScRsp": ["retcode", "auth_appid", "authkey"],
    "GetRelicBoxDataScRsp": ["relic_id_list"],
    "OpenRelicBoxScRsp": ["relic_id", "box_relic"],
    "ConfirmRelicBoxScRsp": [],
}
COMMANDS = ["PlayerLoginFinishScRsp"] + [m for m in MESSAGES if m.endswith(("ScRsp", "ScNotify"))]
SCALARS = {"uint32": ("u32", "0"), "uint64": ("u64", "0"), "int64": ("i64", "0"),
           "bool": ("bool", "false"), "string": ("str", '""')}


def snake(name):
    return re.sub(r"(?<=[a-z])(?=[A-Z])", "_", name).lower()


COPYING = set()


def message(proto_dir, name, wanted):
    rust = (proto_dir / f"{name}.rs").read_text(encoding="utf-8")
    body = re.search(r"fn merge_from\(.*?\n    \}", rust, re.S).group(0)
    arms = re.findall(r"(\d+) => \{\s*(.*?)\s*\},?\n", body, re.S)
    fields, code = [], []
    for spec in wanted:
        field, optional = spec.rstrip("?"), spec.endswith("?")
        blood = snake(field)
        mine = [(int(tag), how) for tag, how in arms if re.search(rf"self\.{field}\b", how)]
        if not mine:
            sys.exit(f"{name} has no field {field}")
        number = mine[0][0] >> 3
        assert all(tag >> 3 == number for tag, _ in mine), (name, field)
        declared = re.search(rf"pub {field}: (.*?),\n", rust).group(1)
        inner = re.search(r"(?:MessageField|Vec)<super::(\w+)::\w+>", declared)
        if inner:
            child = inner.group(1)
            assert child in MESSAGES, f"{name}.{field} is a {child}, add it to MESSAGES"
        how = " ".join(h for _, h in mine)
        repeated = declared.startswith("::std::vec::Vec")
        if repeated and inner:
            fields.append(f"{blood}: Vec<{child}> = []")
            code.append(f"{number} if f.wire() is .LengthDelimited => {{\n"
                        f"                let item = {child} {{}}\n"
                        f"                item.merge(r.child(data, f)?, data)?\n"
                        f"                m.{blood}.push(move item)\n            }}")
        elif repeated:
            assert "uint32" in how, (name, field, how)
            fields.append(f"{blood}: Vec<u32> = []")
            code.append(f"{number} if f.wire() is .Varint | .LengthDelimited => "
                        f"r.read_repeated_uint32(data, f, mut m.{blood})?")
        elif inner and optional:
            fields.append(f"{blood}: Option<{child}> = .None")
            code.append(f"{number} if f.wire() is .LengthDelimited => {{\n"
                        f"                let inner = std.mem.take(mut m.{blood}) ?? {child} {{}}\n"
                        f"                inner.merge(r.child(data, f)?, data)?\n"
                        f"                m.{blood} = .Some(move inner)\n            }}")
        elif inner:
            fields.append(f"{blood}: {child} = {child} {{}}")
            code.append(f"{number} if f.wire() is .LengthDelimited => "
                        f"m.{blood}.merge(r.child(data, f)?, data)?")
        else:
            kind = re.search(r"is\.read_(\w+)\(", how).group(1)
            blood_type, default = SCALARS[kind]
            wire = "LengthDelimited" if kind == "string" else "Varint"
            fields.append(f"{blood}: {blood_type} = {default}")
            code.append(f"{number} if f.wire() is .{wire} => m.{blood} = r.{kind}(data, f)?")
    # Plain numbers copy, and so do messages of them
    copies = not any("[]" in f or "Option" in f or '""' in f for f in fields) and all(
        child in COPYING for f in fields for child in re.findall(r"= (\w+) \{", f))
    if copies:
        COPYING.add(name)
    out = (["@derive(Copy)"] if copies else []) + [f"pub struct {name} {{"] + [f"    pub {f}" for f in fields] + ["}", ""]
    out += [f"/// Reads the fields of `r` into `m`, as protobuf merges a message that comes in parts.",
            f"pub fn {name}.merge(mut m: {name}, move r: proto.Reader, data: [u8]) fails {{ proto.Error }} {{",
            "    while r.next(data)? is .Some(f) {",
            "        match f.number() {"]
    out += [f"            {c}," for c in code]
    out += ["            _ => {},", "        }", "    }", "}", ""]
    if name in COMMANDS:
        out += [f"pub fn {name}.decode(data: [u8]) -> {name} fails {{ proto.Error }} {{",
                f"    let m = {name} {{}}",
                "    m.merge(proto.Reader.new(data, LIMITS)?, data)?",
                "    m", "}", ""]
    return "\n".join(out)


def write(path, lines):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines).rstrip("\n") + "\n", encoding="utf-8", newline="\n")


def main():
    root = Path(__file__).resolve().parent.parent
    network = Path(sys.argv[1]) / "src/network"
    version = re.search(r'^version = "(.*)"', (Path(sys.argv[1]) / "Cargo.toml").read_text(), re.M).group(1)
    origin = f"/// Generated by tools/gen_wire.py from reliquary {version} (MIT, copyright 2024 IceDynamix). Don't edit."

    ids = dict(re.findall(r"pub const (\w+): u16 = (\d+)u16;", (network / "command/command_id.rs").read_text()))
    out = [origin, "/// The game's messages, only the ones and the fields the archiver reads.", "namespace rqa.wire", "",
           "/// A login's inventory is one message, and bigger than the default lets through.",
           "priv const LIMITS: proto.Options = proto.Options { max_message_bytes: 67_108_864, max_fields: 67_108_864 }", ""]
    out += ["/// The commands' ids."]
    out += [f"pub const {snake(c).upper()}: u16 = {ids[c]}" for c in COMMANDS] + [""]
    out += [message(network / "command/proto", name, fields) for name, fields in MESSAGES.items()]
    write(root / "src/gen/wire.blood", out)

    crypto = (network / "crypto.rs").read_text()
    keys = []
    for number, value in re.findall(r"^ +(\d+) => +(concat!\(.*?\)|\"[^\"]+\"),", crypto, re.S | re.M):
        keys.append((int(number), "".join(re.findall(r'"([^"]+)"', value))))
    assert len(keys) >= 32, len(keys)
    out = [origin, "/// The key each game version starts a connection with, in base64.", "namespace rqa.wire", "",
           "pub fn initial_key(version: u32) -> Option<str> {", "    match version {"]
    out += [f'        {number} => .Some("{value}"),' for number, value in keys]
    out += ["        _ => .None,", "    }", "}"]
    write(root / "src/gen/keys.blood", out)
    print(f"reliquary {version}: {len(MESSAGES)} messages, {len(keys)} keys")


main()
