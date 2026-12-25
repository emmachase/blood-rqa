//! The Rust side of checking rqa-blood.
//!
//!     golden make DATA_DIR KEYS OUT.pcap SEED    a made-up login, in the current game version's format
//!     golden commands FILE.pcap[ng]              every command reliquary decodes from a capture
//!     golden events FILE.pcap[ng]                every message the optimizer is sent of it
//!
//! DATA_DIR has the game's config files, KEYS is rqa-blood's src/gen/keys.blood.

use std::collections::HashMap;
use std::fs;
use std::io::{BufWriter, Cursor, Write};

use base64::Engine;
use pcap_file::pcap::{PcapPacket, PcapReader, PcapWriter};
use pcap_file::pcapng::{Block, PcapNgReader};
use protobuf::{Message, MessageField};
use rand_mt::Mt64;
use reliquary::network::command::command_id as id;
use reliquary::network::command::proto::{
    Avatar::Avatar, AvatarPathData::AvatarPathData, AvatarPathSkillTree::AvatarPathSkillTree, AvatarSync::AvatarSync,
    BoxRelic::BoxRelic, ConfirmRelicBoxScRsp::ConfirmRelicBoxScRsp, DoGachaScRsp::DoGachaScRsp, Equipment::Equipment, GachaInfo::GachaInfo, GachaItem::GachaItem,
    GetAvatarDataScRsp::GetAvatarDataScRsp, GetBagScRsp::GetBagScRsp, GetGachaInfoScRsp::GetGachaInfoScRsp,
    GetRelicBoxDataScRsp::GetRelicBoxDataScRsp, Item::Item, Material::Material, OpenRelicBoxScRsp::OpenRelicBoxScRsp,
    PlayerBasicInfo::PlayerBasicInfo, PlayerGetTokenScRsp::PlayerGetTokenScRsp, PlayerLoginScRsp::PlayerLoginScRsp,
    PlayerSyncScNotify::PlayerSyncScNotify, Relic::Relic, RelicAffix::RelicAffix,
    SetAvatarEnhancedIdScRsp::SetAvatarEnhancedIdScRsp,
};
use export::fribbels::{CaptureEvent, OptimizerEvent, OptimizerExporter};
use reliquary::network::{ConnectionPacket, GamePacket, GameSniffer};
use serde_json::Value;

// The archiver itself can't be a dependency: its build downloads the game's data, and has to parse
// whatever is there today
#[allow(dead_code, unused_imports)]
#[path = "../../../../rqa-klin/src/export/mod.rs"]
mod export;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["make", data, keys, out, seed] => make(data, keys, out, seed.parse().unwrap()),
        ["commands", file] => commands(file),
        ["events", file] => events(file),
        _ => panic!("see the top of main.rs"),
    }
}

// ---- What reliquary decodes ----

fn frames(file: &str) -> Vec<Vec<u8>> {
    let bytes = fs::read(file).unwrap();
    if bytes.starts_with(&[0x0A, 0x0D, 0x0D, 0x0A]) {
        let mut reader = PcapNgReader::new(Cursor::new(bytes)).unwrap();
        let mut frames = Vec::new();
        while let Some(Ok(block)) = reader.next_block() {
            match block {
                Block::EnhancedPacket(p) => frames.push(p.data.to_vec()),
                Block::SimplePacket(p) => frames.push(p.data.to_vec()),
                Block::Packet(p) => frames.push(p.data.to_vec()),
                _ => {}
            }
        }
        return frames;
    }
    let mut reader = PcapReader::new(Cursor::new(bytes)).unwrap();
    let mut frames = Vec::new();
    while let Some(Ok(packet)) = reader.next_packet() {
        frames.push(packet.data.to_vec());
    }
    frames
}

/// Like the capture filter: UDP on the game's ports, not in a fragment
fn is_game_frame(d: &[u8]) -> bool {
    let udp = match d.get(12..14) {
        Some([8, 0]) if d.len() >= 34 && d[23] == 17 && d[20] & 0x1F == 0 && d[21] == 0 => 14 + (d[14] & 15) as usize * 4,
        Some([0x86, 0xDD]) if d.len() >= 54 && d[20] == 17 => 54,
        _ => return false,
    };
    d.len() >= udp + 4 && d[udp..udp + 4].chunks(2).any(|p| (23301..=23302).contains(&u16::from_be_bytes([p[0], p[1]])))
}

fn fnv(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf29ce484222325, |h, b| (h ^ *b as u64).wrapping_mul(0x100000001b3))
}

fn commands(file: &str) {
    let mut out = BufWriter::new(std::io::stdout().lock());
    let mut sniffer = GameSniffer::new();
    for frame in frames(file).into_iter().filter(|f| is_game_frame(f)) {
        match sniffer.receive_packet(frame) {
            Err(_) => writeln!(out, "undecodable").unwrap(),
            Ok(packets) => {
                for packet in packets {
                    match packet {
                        GamePacket::Connection(ConnectionPacket::HandshakeRequested) => writeln!(out, "handshake requested"),
                        GamePacket::Connection(ConnectionPacket::HandshakeEstablished { conv_id }) => writeln!(out, "{conv_id} established"),
                        GamePacket::Connection(ConnectionPacket::Disconnected) => writeln!(out, "disconnected"),
                        GamePacket::Connection(_) => Ok(()),
                        GamePacket::Commands { conv_id, result: Ok(c) } => {
                            writeln!(out, "{conv_id} {} {} {:016x} {:016x}", c.command_id, c.proto_data.len(), fnv(&c.proto_header), fnv(&c.proto_data))
                        }
                        GamePacket::Commands { conv_id, result: Err(_) } => writeln!(out, "{conv_id} bad command"),
                    }
                    .unwrap()
                }
            }
        }
    }
}

/// As reliquary-archiver's `accounts.rs` does it, for one source
fn events(file: &str) {
    let mut out = BufWriter::new(std::io::stdout().lock());
    let mut sniffer = GameSniffer::new();
    let mut exporters: HashMap<u32, OptimizerExporter> = HashMap::new();
    for frame in frames(file).into_iter().filter(|f| is_game_frame(f)) {
        for packet in sniffer.receive_packet(frame).unwrap_or_default() {
            let GamePacket::Commands { conv_id, result: Ok(command) } = packet else { continue };
            let exporter = exporters.entry(conv_id).or_default();
            let was_initialized = exporter.is_initialized();
            let learned = exporter.read_command(command);
            let Some(uid) = exporter.uid() else { continue };
            let live = was_initialized && !learned.iter().any(|e| matches!(e, CaptureEvent::LoggedIn));
            for message in learned.iter().filter_map(OptimizerEvent::project) {
                writeln!(out, "{uid} {live} {}", serde_json::to_string(&message).unwrap()).unwrap();
            }
        }
    }
}

// ---- A made-up login ----

struct Rng(Mt64);

impl Rng {
    fn below(&mut self, n: u32) -> u32 {
        (self.0.next_u64() % n as u64) as u32
    }
    fn chance(&mut self, percent: u32) -> bool {
        self.below(100) < percent
    }
    fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len() as u32) as usize]
    }
}

fn config(dir: &str, name: &str) -> Vec<Value> {
    serde_json::from_slice(&fs::read(format!("{dir}/{name}.json")).unwrap()).unwrap()
}

fn number(v: &Value, key: &str) -> u32 {
    v[key].as_u64().unwrap() as u32
}

struct Game {
    relics: Vec<(u32, u32, u32)>, // id, main affix group, stars
    main_affixes: HashMap<u32, Vec<u32>>,
    sub_affixes: HashMap<u32, Vec<u32>>,
    light_cones: Vec<u32>,
    items: Vec<u32>,
    avatars: Vec<u32>,
    bases: HashMap<u32, u32>,
}

impl Game {
    fn load(dir: &str) -> Game {
        let groups = |name: &str| {
            let mut groups: HashMap<u32, Vec<u32>> = HashMap::new();
            for a in config(dir, name) {
                groups.entry(number(&a, "GroupID")).or_default().push(number(&a, "AffixID"));
            }
            groups
        };
        let ids = |name: &str, key: &str| config(dir, name).iter().map(|v| number(v, key)).collect::<Vec<_>>();
        Game {
            relics: config(dir, "RelicConfig").iter().map(|r| (number(r, "ID"), number(r, "MainAffixGroup"), number(r, "MaxLevel") / 3)).collect(),
            main_affixes: groups("RelicMainAffixConfig"),
            sub_affixes: groups("RelicSubAffixConfig"),
            light_cones: ids("EquipmentConfig", "EquipmentID"),
            items: ids("ItemConfig", "ID"),
            avatars: ids("AvatarConfig", "AvatarID"),
            bases: config(dir, "MultiplePathAvatarConfig").iter().map(|m| (number(m, "AvatarID"), number(m, "BaseAvatarID"))).collect(),
        }
    }

    fn base(&self, avatar: u32) -> u32 {
        *self.bases.get(&avatar).unwrap_or(&avatar)
    }

    fn affixes(&self, rng: &mut Rng, stars: u32, count: u32) -> Vec<RelicAffix> {
        let known = &self.sub_affixes[&stars];
        (0..count)
            .map(|_| RelicAffix {
                // Now and then one that isn't in the game's data
                affix_id: if rng.chance(1) { 99 } else { *rng.pick(known) },
                cnt: 1 + rng.below(6),
                step: rng.below(11),
                ..Default::default()
            })
            .collect()
    }

    fn relic(&self, rng: &mut Rng, unique_id: u32) -> Relic {
        let (tid, group, stars) = *rng.pick(&self.relics);
        let subs = rng.below(5);
        Relic {
            unique_id,
            tid: if rng.chance(1) { 999_999 } else { tid },
            main_affix_id: if rng.chance(1) { 98 } else { *rng.pick(&self.main_affixes[&group]) },
            level: rng.below(16),
            exp: rng.below(1000),
            sub_affix_list: self.affixes(rng, stars, subs),
            reforge_sub_affix_list: if rng.chance(5) { self.affixes(rng, stars, 4) } else { vec![] },
            preview_sub_affix_list: if rng.chance(5) { self.affixes(rng, stars, 3) } else { vec![] },
            equip_avatar_id: if rng.chance(30) { *rng.pick(&self.avatars) } else { 0 },
            is_protected: rng.chance(30),
            is_discarded: rng.chance(10),
            ..Default::default()
        }
    }

    fn light_cone(&self, rng: &mut Rng, unique_id: u32) -> Equipment {
        Equipment {
            unique_id,
            tid: if rng.chance(1) { 1 } else { *rng.pick(&self.light_cones) },
            level: 1 + rng.below(80),
            promotion: rng.below(7),
            rank: 1 + rng.below(5),
            equip_avatar_id: if rng.chance(30) { *rng.pick(&self.avatars) } else { 0 },
            is_protected: rng.chance(30),
            ..Default::default()
        }
    }

    fn material(&self, rng: &mut Rng, tid: u32) -> Material {
        Material { tid, num: rng.below(5_000_000), ..Default::default() }
    }

    fn path(&self, rng: &mut Rng, avatar_id: u32) -> AvatarPathData {
        let mut points: Vec<u32> = (0..25).filter(|_| rng.chance(80)).collect();
        points.retain(|&p| p < 19 || rng.0.next_u64() % 3 == 0);
        AvatarPathData {
            avatar_id,
            rank: rng.below(7),
            avatar_path_skill_tree: points
                .into_iter()
                .map(|point_id| AvatarPathSkillTree { point_id, level: 1 + rng.below(10), ..Default::default() })
                .collect(),
            ExRankList: (0..rng.below(4)).map(|i| avatar_id * 10 + i).collect(),
            skilltree_version: rng.below(2),
            ..Default::default()
        }
    }

    fn avatar(&self, rng: &mut Rng, base_avatar_id: u32) -> Avatar {
        Avatar { base_avatar_id, level: 1 + rng.below(80), promotion: rng.below(7), ..Default::default() }
    }
}

/// One direction of a KCP connection
struct Stream {
    conv: u32,
    port: u16,
    next: u32,
    sent: bool,
}

const MAGIC: u32 = 0x9D74C714;

impl Stream {
    fn segment(&self, command: u8, left: u8, number: u32, data: &[u8]) -> Vec<u8> {
        let mut s = Vec::new();
        s.extend(self.conv.to_le_bytes());
        s.extend(0xDEADBEEFu32.to_le_bytes()); // token
        s.extend([command, left]);
        s.extend(1024u16.to_le_bytes());
        s.extend(12345u32.to_le_bytes());
        s.extend(number.to_le_bytes());
        s.extend(0u32.to_le_bytes());
        s.extend((data.len() as u32).to_le_bytes());
        s.extend(data);
        s
    }

    /// The segments of an encrypted command
    fn command(&mut self, rng: &mut Rng, key: &[u8], command_id: u16, header: &[u8], message: &[u8]) -> Vec<Vec<u8>> {
        let mut plain = MAGIC.to_be_bytes().to_vec();
        plain.extend(command_id.to_be_bytes());
        plain.extend((header.len() as u16).to_be_bytes());
        plain.extend((message.len() as u32).to_be_bytes());
        plain.extend(header);
        plain.extend(message);
        plain.extend(0xD7A152C8u32.to_be_bytes());
        for (i, b) in plain.iter_mut().enumerate() {
            *b ^= key[i % key.len()];
        }
        let size = 900 + rng.below(300) as usize;
        let count = plain.len().div_ceil(size);
        assert!(count <= 256);
        plain
            .chunks(size)
            .enumerate()
            .map(|(i, part)| {
                self.next += 1;
                self.segment(81, (count - 1 - i) as u8, self.next - 1, part)
            })
            .collect()
    }
}

fn frame(stream: &Stream, payload: &[u8]) -> Vec<u8> {
    let mut f = vec![2; 12];
    f.extend([8, 0, 0x45, 0]);
    f.extend((28 + payload.len() as u16).to_be_bytes());
    f.extend([0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
    let (from, to) = if stream.sent { (stream.port, 23301) } else { (23301, stream.port) };
    f.extend(from.to_be_bytes());
    f.extend(to.to_be_bytes());
    f.extend((8 + payload.len() as u16).to_be_bytes());
    f.extend([0, 0]);
    f.extend(payload);
    f
}

fn handshake(code: u32, conv: u32) -> Vec<u8> {
    let mut h = code.to_be_bytes().to_vec();
    h.extend(conv.to_be_bytes());
    h.resize(20, 0);
    h
}

fn make(data: &str, keys: &str, out: &str, seed: u64) {
    let game = Game::load(data);
    let mut rng = Rng(Mt64::new(seed));
    let keys = fs::read_to_string(keys).unwrap();
    let keys: Vec<&str> = keys.split('"').filter(|s| s.len() > 1000).collect();
    let key = base64::prelude::BASE64_STANDARD.decode(rng.pick(&keys)).unwrap();
    let key_seed = rng.0.next_u64();
    let mut mt = Mt64::new(key_seed);
    let session: Vec<u8> = (0..512).flat_map(|_| mt.next_u64().to_be_bytes()).collect();

    // The handshake gives the conversation's bytes the other way around from KCP
    let conv = 0x1234_5600 + rng.below(200);
    let mut down = Stream { conv, port: 50001, next: 0, sent: false };
    let mut up = Stream { conv, port: 50001, next: 0, sent: true };
    let mut frames = vec![frame(&up, &handshake(0xFF, 0)), frame(&down, &handshake(0x145, conv))];

    let mut relic_ids = 1000..;
    let mut relics = |rng: &mut Rng, n: u32| (0..n).map(|_| game.relic(rng, relic_ids.next().unwrap())).collect::<Vec<_>>();
    let trailblazer_gender = rng.below(2);
    let owned: Vec<u32> = game.avatars.iter().copied().filter(|&a| if a > 8000 { a % 2 == trailblazer_gender } else { rng.chance(80) }).collect();
    let mut bases: Vec<u32> = owned.iter().map(|&a| game.base(a)).collect();
    bases.sort();
    bases.dedup();
    let items: Vec<u32> = game.items.iter().copied().filter(|_| rng.chance(30)).collect();

    let mut messages: Vec<(u16, Vec<u8>)> = Vec::new();
    let mut say = |id: u16, m: &dyn protobuf::MessageDyn| messages.push((id, m.write_to_bytes_dyn().unwrap()));

    let relic_count = 600 + rng.below(1500);
    say(id::PlayerLoginScRsp, &PlayerLoginScRsp {
        basic_info: MessageField::some(PlayerBasicInfo {
            nickname: "Nobody\u{2728}".into(),
            stellar_jade_count: rng.below(100_000),
            oneric_shard_count: rng.below(10_000),
            ..Default::default()
        }),
        ..Default::default()
    });
    say(id::GetGachaInfoScRsp, &GetGachaInfoScRsp {
        gacha_info_list: vec![GachaInfo { gacha_id: 2001, prize_item_list: vec![1003, 1001, 1009, 1001], ..Default::default() }],
        ..Default::default()
    });
    // More than one bag, as the rest of a login's commands come in any order
    let mut bag = GetBagScRsp {
        relic_list: relics(&mut rng, relic_count),
        equipment_list: (1..=200 + rng.below(300)).map(|i| game.light_cone(&mut rng, i)).collect(),
        material_list: items.iter().map(|&i| game.material(&mut rng, i)).collect(),
        ..Default::default()
    };
    bag.material_list.push(Material { tid: 4_000_000_000, num: 1, ..Default::default() });
    say(id::GetBagScRsp, &bag);
    say(id::GetRelicBoxDataScRsp, &GetRelicBoxDataScRsp { relic_id_list: vec![1003, 1001], ..Default::default() });
    say(id::OpenRelicBoxScRsp, &OpenRelicBoxScRsp { relic_id: 1009, ..Default::default() });
    say(id::OpenRelicBoxScRsp, &OpenRelicBoxScRsp {
        box_relic: MessageField::some(BoxRelic { tid: game.relics[0].0, main_affix_id: 1, ..Default::default() }),
        ..Default::default()
    });
    // Changes to what the bag had, and to what it didn't
    let mut changed = relics(&mut rng, 5);
    changed.extend((0..5).map(|i| game.relic(&mut rng, 1010 + i)));
    say(id::PlayerSyncScNotify, &PlayerSyncScNotify {
        relic_list: changed,
        equipment_list: vec![game.light_cone(&mut rng, 3), game.light_cone(&mut rng, 9000)],
        material_list: vec![game.material(&mut rng, items[0])],
        del_relic_list: vec![1001, 1002, 77],
        del_equipment_list: vec![5, 6],
        basic_info: MessageField::some(PlayerBasicInfo { stellar_jade_count: rng.below(100_000), oneric_shard_count: 7, ..Default::default() }),
        ..Default::default()
    });
    say(id::DoGachaScRsp, &DoGachaScRsp {
        gacha_id: 2001,
        next_gacha_random: 12,
        gacha_item_list: vec![GachaItem { gacha_item: MessageField::some(Item { item_id: 1003, ..Default::default() }), ..Default::default() }],
        ..Default::default()
    });
    // One of the avatars comes after the characters, and one never does
    let late = bases.pop().unwrap();
    let missing = bases.pop().unwrap();
    say(id::PlayerSyncScNotify, &PlayerSyncScNotify {
        avatar_sync: MessageField::some(AvatarSync {
            avatar_path_data_info_list: vec![game.path(&mut rng, owned[0]), game.path(&mut rng, 5)],
            ..Default::default()
        }),
        ..Default::default()
    });
    say(id::SetAvatarEnhancedIdScRsp, &SetAvatarEnhancedIdScRsp { growth_avatar_id: owned[0], skilltree_version: 3, ..Default::default() });
    say(id::PlayerSyncScNotify, &PlayerSyncScNotify {
        avatar_sync: MessageField::some(AvatarSync { avatar_list: vec![game.avatar(&mut rng, late)], ..Default::default() }),
        ..Default::default()
    });
    say(id::GetAvatarDataScRsp, &GetAvatarDataScRsp {
        avatar_list: bases.iter().map(|&b| game.avatar(&mut rng, b)).collect(),
        avatar_path_data_info_list: owned.iter().map(|&a| game.path(&mut rng, a)).collect(),
        ..Default::default()
    });
    say(id::PlayerLoginFinishScRsp, &PlayerLoginScRsp::default());

    // What happens after the login, which live sync sends
    let light_cone = |rng: &mut Rng| *rng.pick(&game.light_cones);
    let pulled = |items: Vec<u32>| items.into_iter()
        .map(|item_id| GachaItem { gacha_item: MessageField::some(Item { item_id, ..Default::default() }), ..Default::default() })
        .collect::<Vec<_>>();
    let featured = light_cone(&mut rng);
    say(id::GetGachaInfoScRsp, &GetGachaInfoScRsp {
        gacha_info_list: vec![
            GachaInfo { gacha_id: 1001, prize_item_list: vec![1003, featured], ..Default::default() },
            GachaInfo { gacha_id: 3001, prize_item_list: vec![featured], begin_time: 5, end_time: 4082590800, ..Default::default() },
        ],
        ..Default::default()
    });
    for (gacha_id, retcode) in [(1001, 0), (2001, 0), (3001, 0), (3001, 1), (4001, 0)] {
        let mut items: Vec<u32> = (0..9).map(|_| if rng.chance(50) { light_cone(&mut rng) } else { *rng.pick(&game.avatars) }).collect();
        items.push(featured);
        say(id::DoGachaScRsp, &DoGachaScRsp { gacha_id, retcode, next_gacha_random: 13, gacha_item_list: pulled(items), ..Default::default() });
    }
    say(id::PlayerSyncScNotify, &PlayerSyncScNotify {
        relic_list: relics(&mut rng, 3),
        del_relic_list: vec![1003],
        avatar_sync: MessageField::some(AvatarSync {
            avatar_path_data_info_list: owned.iter().map(|&a| game.path(&mut rng, a)).collect(),
            ..Default::default()
        }),
        ..Default::default()
    });
    say(id::OpenRelicBoxScRsp, &OpenRelicBoxScRsp {
        box_relic: MessageField::some(BoxRelic {
            tid: game.relics[0].0,
            main_affix_id: game.main_affixes[&game.relics[0].1][0],
            level: 3,
            sub_affix_list: game.affixes(&mut rng, game.relics[0].2, 4),
            ..Default::default()
        }),
        ..Default::default()
    });
    say(id::ConfirmRelicBoxScRsp, &ConfirmRelicBoxScRsp::default());
    println!("{} relics, {} characters, {} items, avatar {missing} left out", relic_count, owned.len(), items.len());

    // The token still has the version's key, and the client may use the new one before the capture
    // has seen it
    let token = PlayerGetTokenScRsp { uid: 600_000_000 + rng.below(1000), secret_key_seed: key_seed, ..Default::default() };
    let mut packets: Vec<(bool, Vec<u8>)> = Vec::new();
    for s in up.command(&mut rng, &key, 1, &[], b"\x08\x01") { packets.push((true, s)) }
    for s in up.command(&mut rng, &session, 2, &[1, 2, 3], b"\x08\x02") { packets.push((true, s)) }
    for s in down.command(&mut rng, &key, id::PlayerGetTokenScRsp, &[9; 5], &token.write_to_bytes().unwrap()) { packets.push((false, s)) }
    let established = packets.len();
    for (command_id, message) in &messages {
        let header = vec![7; rng.below(40) as usize];
        for s in down.command(&mut rng, &session, *command_id, &header, message) { packets.push((false, s)) }
        if rng.chance(50) { packets.push((true, up.segment(82, 0, down.next - 1, &[]))) }
    }

    // The network swaps some neighbors, repeats some, and several segments can share a packet
    let mut i = established;
    while i + 1 < packets.len() {
        if rng.chance(15) { packets.swap(i, i + 1) }
        i += 1;
    }
    let mut sent = Vec::new();
    for (direction, segment) in packets {
        if rng.chance(8) { sent.push((direction, segment.clone())) }
        match sent.last_mut() {
            Some((d, last)) if *d == direction && last.len() + segment.len() < 1300 => last.extend(segment),
            _ => sent.push((direction, segment)),
        }
    }
    for (direction, payload) in &sent {
        frames.push(frame(if *direction { &up } else { &down }, payload));
        if rng.chance(3) { frames.push(vec![0xAB; 60]) } // Other traffic
    }
    frames.push(frame(&down, &handshake(404, conv)));

    let mut writer = PcapWriter::new(fs::File::create(out).unwrap()).unwrap();
    for (i, f) in frames.iter().enumerate() {
        writer.write_packet(&PcapPacket::new(std::time::Duration::from_millis(i as u64), f.len() as u32, f)).unwrap();
    }
}
