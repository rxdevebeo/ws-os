//! Проверка инвариантов [`Tree`] для фаззера и тестов.
//!
//! [`run`] разбирает байты: первый решает, строить ли дерево из архива cpio
//! (остаток входа — архив) или выполнять операции над пустым деревом с
//! маленьким пределом узлов. Пути собираются из короткого алфавита имён
//! (включая `.`, `..` и ссылки), чтобы операции задевали одни и те же узлы.
//! После каждой операции проверяются инварианты; нарушение — паника.

use crate::{FileData, Kind, Names, Node, Tree, normalize, parent_of};
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// Файл в памяти для проверки: только длина.
pub struct TestFile(Names);

impl TestFile {
    #[allow(clippy::new_without_default)]
    pub const fn new() -> Self {
        Self(Names::new())
    }
}

impl FileData for TestFile {
    fn len(&self) -> u64 {
        0
    }

    fn names(&self) -> Option<&Names> {
        Some(&self.0)
    }
}

type T<'d> = Tree<'d, TestFile>;

const NAMES: [&str; 8] = ["a", "b", "c", "..", ".", "l", "m", ""];

struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }

    /// Путь из 1–4 имён, абсолютный или относительный.
    fn path(&mut self) -> Option<String> {
        let b = self.byte()?;
        let mut out = String::new();
        if b & 0x80 != 0 {
            out.push('/');
        }
        for i in 0..(b & 3) + 1 {
            if i > 0 {
                out.push('/');
            }
            out.push_str(NAMES[usize::from(self.byte()? % 8)]);
        }
        Some(out)
    }
}

/// Выполняет проверку на входе `data`.
pub fn run(data: &[u8]) {
    let mut input = Input(data);
    let Some(first) = input.byte() else { return };
    if first & 1 == 0 {
        // Разбор архива из произвольных байт: без паники, дерево корректно.
        let (tree, _) = T::from_cpio(input.0, 4, |_| true);
        invariants(&tree);
        for (path, _) in tree.iter() {
            let _ = tree.lookup("/", &path, true);
        }
        return;
    }
    let created = usize::from(first >> 1) % 24 + 1;
    let (mut tree, _) = T::from_cpio(&[], created, |_| true);
    let cwds = ["/", "/a", "/a/b"];
    tree.watch("/a");
    let mut copy = BTreeMap::new();
    while let Some(op) = input.byte() {
        let cwd = cwds[usize::from(op >> 5) % 3];
        let Some(path) = input.path() else { return };
        match op % 7 {
            // mkdir, файл, ссылка: new_path + insert.
            k @ 0..=2 => {
                let Ok(canon) = tree.new_path(cwd, &path) else {
                    continue;
                };
                assert_eq!(
                    normalize("/", &canon),
                    canon,
                    "new_path {path:?} gave non-canonical {canon:?}"
                );
                let kind = match k {
                    0 => Kind::Dir,
                    1 => Kind::File(b"x"),
                    _ => match input.path() {
                        Some(t) => Kind::Symlink(t),
                        None => return,
                    },
                };
                let before = tree.len();
                match tree.insert(canon.clone(), kind, 0o644) {
                    Ok(node) => {
                        assert_eq!(tree.len(), before + 1);
                        let (found, n) = tree
                            .lookup("/", &canon, false)
                            .expect("inserted node not found");
                        assert_eq!(
                            (found.as_str(), n.ino),
                            (canon.as_str(), node.ino),
                            "insert {canon:?}"
                        );
                    }
                    Err(e) => {
                        assert!(
                            e == -crate::EEXIST
                                || (e == -crate::ENOSPC && tree.len() >= tree.max_nodes()),
                            "insert {canon:?}: {e}"
                        );
                        assert_eq!(tree.len(), before);
                    }
                }
            }
            // unlink / rmdir.
            3 => {
                let Ok((canon, node)) = tree.lookup(cwd, &path, false) else {
                    continue;
                };
                let before = tree.len();
                let dir = op & 0x10 != 0;
                match tree.remove(&canon, dir) {
                    Ok(()) => {
                        assert_eq!(tree.len(), before - 1);
                        assert!(
                            tree.lookup("/", &canon, false).is_err(),
                            "removed {canon:?} still found"
                        );
                        assert_eq!(matches!(node.kind, Kind::Dir), dir);
                    }
                    Err(_) => assert_eq!(tree.len(), before),
                }
            }
            // rename.
            4 => {
                let Ok((from, node)) = tree.lookup(cwd, &path, false) else {
                    continue;
                };
                let Some(to_path) = input.path() else { return };
                let Ok(to) = tree.new_path(cwd, &to_path) else {
                    continue;
                };
                let before = tree.len();
                let replaced = tree.lookup("/", &to, false).is_ok() && from != to;
                let subtree = tree
                    .iter()
                    .filter(|(k, _)| k.starts_with(&format!("{from}/")))
                    .count();
                match tree.rename(&from, &to, op & 0x10 != 0) {
                    Ok(()) => {
                        assert_eq!(
                            tree.len(),
                            before - usize::from(replaced),
                            "rename {from:?} -> {to:?}: count"
                        );
                        let (_, n) = tree
                            .lookup("/", &to, false)
                            .expect("renamed node not found");
                        assert_eq!(n.ino, node.ino);
                        if from != to {
                            assert!(
                                tree.lookup("/", &from, false).is_err(),
                                "rename left {from:?}"
                            );
                            let moved = tree
                                .iter()
                                .filter(|(k, _)| k.starts_with(&format!("{to}/")))
                                .count();
                            assert_eq!(moved, subtree, "rename {from:?} -> {to:?}: subtree");
                        }
                    }
                    Err(_) => assert_eq!(tree.len(), before),
                }
            }
            // lookup.
            5 => {
                let follow = op & 0x10 != 0;
                if let Ok((canon, node)) = tree.lookup(cwd, &path, follow) {
                    assert_eq!(normalize("/", &canon), canon);
                    assert!(
                        tree.iter().any(|(k, _)| k == canon),
                        "lookup gave missing {canon:?}"
                    );
                    if follow {
                        assert!(
                            !matches!(node.kind, Kind::Symlink(_)),
                            "followed lookup ended at a link"
                        );
                    }
                }
            }
            // list и normalize.
            _ => {
                let norm = normalize(cwd, &path);
                check_normalized(&norm);
                assert_eq!(normalize("/", &norm), norm, "normalize not idempotent");
                if let Ok((
                    dir,
                    Node {
                        kind: Kind::Dir, ..
                    },
                )) = tree.lookup(cwd, &path, true)
                {
                    for (name, _) in tree.list(&dir) {
                        assert!(
                            !name.is_empty() && !name.contains('/'),
                            "list {dir:?}: {name:?}"
                        );
                        let child = if dir == "/" {
                            format!("/{name}")
                        } else {
                            format!("{dir}/{name}")
                        };
                        assert!(
                            tree.iter().any(|(k, _)| k == child),
                            "list {dir:?}: {child:?} missing"
                        );
                    }
                }
            }
        }
        invariants(&tree);
        if op & 0x60 != 0 {
            follow(&mut tree, &mut copy);
        }
    }
}

/// Копия поддерева, которую обновляют только по списку изменений, совпадает с
/// ним.
fn follow(tree: &mut T<'_>, copy: &mut BTreeMap<String, u64>) {
    let changes = tree.take_changes();
    for top in &changes.trees {
        copy.retain(|k, _| !k.starts_with(&format!("{top}/")));
        copy.extend(tree.inside(top).map(|(k, n)| (k, n.ino)));
    }
    for path in changes.paths {
        match tree.get(&path).map(|n| n.ino) {
            Some(ino) => copy.insert(path, ino),
            None => copy.remove(&path),
        };
    }
    let ours = |(k, n): (String, &Node<'_, TestFile>)| {
        let inside = k == "/a" || k.starts_with("/a/");
        inside.then_some((k, n.ino))
    };
    let now: BTreeMap<String, u64> = tree.iter().filter_map(ours).collect();
    assert_eq!(&now, copy, "list of changed names");
}

fn check_normalized(p: &str) {
    assert!(p.starts_with('/'), "{p:?}");
    assert!(p == "/" || !p.ends_with('/'), "{p:?}");
    for c in p.split('/').skip(1) {
        assert!(
            p == "/" || !(c.is_empty() || c == "." || c == ".."),
            "{p:?}: component {c:?}"
        );
    }
}

/// Корень — каталог; ключи канонические; родитель каждого узла — каталог;
/// число узлов в пределе.
fn invariants(tree: &T<'_>) {
    assert!(
        tree.len() <= tree.max_nodes(),
        "{} nodes over {}",
        tree.len(),
        tree.max_nodes()
    );
    let keys: Vec<(String, bool)> = tree
        .iter()
        .map(|(k, n)| (k, matches!(n.kind, Kind::Dir)))
        .collect();
    assert!(
        keys.iter().any(|(k, d)| k == "/" && *d),
        "no root directory"
    );
    assert_eq!(keys.len(), tree.len(), "nodes outside of the tree");
    tree.assert_sums();
    for (k, _) in &keys {
        check_normalized(k);
        if k != "/" {
            let parent = parent_of(k);
            assert!(
                keys.iter().any(|(p, d)| p == parent && *d),
                "{k:?}: parent {parent:?} is not a directory"
            );
        }
    }
}
