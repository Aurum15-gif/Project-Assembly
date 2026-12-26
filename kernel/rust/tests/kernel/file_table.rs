//! The table of the files whose metadata is in memory, and what the kernel
//! reads from the disk for it.

use project_rust_kernel::host as kernel;

use crate::disk::{
    directory, directory_inode, entries, file_inode, link_inode, short_link, Disk, Entry, Read, Row, DIRECTORY, FILE,
    LINK, OWNER, ROOT, ROWS, SIZES,
};
use crate::machine::{at, put};
use kernel::ext4_mount::{BAD_DIRECTORY, BAD_INODE, BUILT, GEOMETRY};

const TOO_LARGE: u32 = 3;

/// A page of the kernel, with memory behind it that a call may not touch.
#[repr(C, align(4096))]
struct Page([u8; 4096], [u8; 16]);

impl Page {
    fn new() -> Self {
        Self([0xA5; 4096], [0xA5; 16])
    }
}

fn links(mut inode: Vec<u8>, count: u16) -> Vec<u8> {
    put(&mut inode, 26, count);
    inode
}

fn sized(mut inode: Vec<u8>, size: u64) -> Vec<u8> {
    put(&mut inode, 4, size as u32);
    put(&mut inode, 108, (size >> 32) as u32);
    inode
}

#[test]
fn the_table_starts_with_only_the_root_directory() {
    for size in SIZES {
        let disk = Disk::new(size);
        disk.put(ROOT, directory_inode(2 * size));
        disk.put_block(ROOT, 0, directory(size, ROOT, ROOT, &[(11, b"unread", FILE)]));
        disk.put_block(ROOT, 1, entries(size, &[(12, b"late", DIRECTORY)]));
        assert_eq!(disk.build(), BUILT);
        assert_eq!((disk.count(), disk.header().used), (1, 0));
        let root = Row {
            inode: ROOT,
            mode: 0o040755,
            uid: OWNER.0,
            gid: OWNER.1,
            links: 2,
            size: 2 * size as u32,
            blocks: 8,
            parent: disk.address(0),
            kind: DIRECTORY,
            references: 1,
            ..Row::default()
        };
        assert_eq!(disk.row(0), root);
        assert_eq!(disk.row(1), Row::default());
        assert!(!disk.reads().contains(&Read::Inode(11)));
    }
}

#[test]
fn a_broken_root_directory_leaves_the_table_empty() {
    for size in SIZES {
        let disk = Disk::new(size);
        let fails = |status: u32| {
            assert_eq!(disk.build(), status);
            assert_eq!((disk.count(), disk.header().used), (0, 0));
        };
        fails(BAD_INODE);
        disk.put(ROOT, directory_inode(2 * size));
        disk.put_block(ROOT, 0, directory(size, ROOT, ROOT, &[]));
        disk.put_block(ROOT, 1, entries(size, &[]));
        assert_eq!(disk.build(), BUILT);

        disk.with_inode(ROOT, file_inode(size), || fails(BAD_INODE));
        disk.with_inode(ROOT, sized(directory_inode(size), 1 << 32), || fails(TOO_LARGE));
        for length in [0, size - 4, size + 4] {
            disk.with_inode(ROOT, directory_inode(length), || fails(BAD_DIRECTORY));
        }
        for block in [None, Some(vec![0; size])] {
            disk.with_block(ROOT, 0, block.clone(), || fails(BAD_DIRECTORY));
            disk.with_block(ROOT, 1, block, || fails(BAD_DIRECTORY));
        }
        let own: Entry = (ROOT, b".", DIRECTORY);
        let parent: Entry = (ROOT, b"..", DIRECTORY);
        for names in [
            &[own][..],
            &[parent, own],
            &[(3, b".", DIRECTORY), parent],
            &[own, (3, b"..", DIRECTORY)],
            &[(ROOT, b".", FILE), parent],
            &[own, (ROOT, b"..", FILE)],
            &[own, parent, own],
            &[own, parent, (3, b"..", DIRECTORY)],
            &[own, parent, (ROOT, b"loop", DIRECTORY)],
        ] {
            disk.with_block(ROOT, 0, Some(entries(size, names)), || fails(BAD_DIRECTORY));
        }
        assert_eq!(disk.build(), BUILT);
    }
}

#[test]
fn the_table_needs_a_complete_description_of_the_disk() {
    let disk = Disk::new(4096);
    disk.put_directory(ROOT, ROOT, &[]);
    let good = disk.header();
    let mut largest = good;
    largest.capacity = kernel::ext4_growth::CACHE_BYTES as u32;
    disk.set_header(largest);
    assert_eq!(disk.build(), BUILT);
    let changes: [fn(&mut crate::disk::Header); 13] = [
        |header| header.arena = 0,
        |header| (header.arena, header.capacity) = (u64::MAX, 1),
        |header| header.capacity = kernel::ext4_growth::CACHE_BYTES as u32 + 1,
        |header| header.block_size = 512,
        |header| header.block_size = 3072,
        |header| header.block_size = 8192,
        |header| header.inode_count = 1,
        |header| header.has_filetype = 2,
        |header| header.inode_size = 127,
        |header| header.inode_size = 4097,
        |header| header.read_inode = 0,
        |header| header.copy_block = 0,
        |header| header.block_size = 0,
    ];
    for change in changes {
        let mut header = good;
        change(&mut header);
        disk.set_header(header);
        assert_eq!(disk.build(), GEOMETRY, "{header:?}");
        assert_eq!(disk.count(), 0);
    }
    // SAFETY: neither is the address of a table, so nothing is read there.
    unsafe {
        assert_eq!(kernel::ext4_mount::ext4_namespace_build(0), GEOMETRY);
        assert_eq!(kernel::ext4_mount::ext4_namespace_build(disk.namespace() + 4), GEOMETRY);
    }
}

#[test]
fn times_use_only_the_extra_fields_that_an_inode_has() {
    let disk = Disk::new(4096);
    disk.put_directory(ROOT, ROOT, &[]);
    let mut inode = directory_inode(4096);
    // Last access, change of the inode, change of the contents.
    for (offset, seconds) in [(8, -2i32), (12, 123), (16, i32::MIN)] {
        put(&mut inode, offset, seconds as u32);
    }
    let times = |inode: &[u8]| {
        disk.put(ROOT, inode.to_vec());
        assert_eq!(disk.build(), BUILT);
        disk.times(0)
    };
    assert_eq!(times(&inode), [(-2, 0), (i64::from(i32::MIN), 0), (123, 0)]);

    inode.resize(256, 0);
    let mut header = disk.header();
    header.inode_size = 256;
    disk.set_header(header);
    for (offset, extra) in [(132, (999_999_999 << 2) | 3), (136, (42 << 2) | 1), (140, (1 << 2) | 2u32)] {
        put(&mut inode, offset, extra);
    }
    let changed = ((3 << 32) + 123, 999_999_999);
    put(&mut inode, 128, 16u16);
    assert_eq!(times(&inode), [((2 << 32) - 2, 1), (1 << 31, 42), changed]);
    // Only the first of the extra times fits.
    put(&mut inode, 128, 8u16);
    assert_eq!(times(&inode), [(-2, 0), (i64::from(i32::MIN), 0), changed]);
    put(&mut inode, 132, 1_000_000_000u32 << 2);
    disk.put(ROOT, inode);
    assert_eq!(disk.build(), BAD_INODE);
}

/// All orders of `items`.
fn orders(items: &[u32]) -> Vec<Vec<u32>> {
    let [first, rest @ ..] = items else { return vec![Vec::new()] };
    let mut all = Vec::new();
    for order in orders(rest) {
        for place in 0..=order.len() {
            let mut order = order.clone();
            order.insert(place, *first);
            all.push(order);
        }
    }
    all
}

/// Find the directories of every tree in every order, a parent always before
/// its children. Returns how many trees there are, and how many ways.
fn find_every_tree(size: usize, children: &[u32]) -> (usize, usize) {
    let disk = Disk::new(size);
    let all: Vec<u32> = [ROOT].iter().chain(children).copied().collect();
    let (mut trees, mut ways) = (0, 0);
    for choice in 0..all.len().pow(children.len() as u32) {
        let parent_of = |child: u32| {
            let index = children.iter().position(|&other| other == child).unwrap();
            all[choice / all.len().pow(index as u32) % all.len()]
        };
        let below = |parent: u32| children.iter().copied().filter(move |&child| parent_of(child) == parent);
        let possible: Vec<_> = orders(children)
            .into_iter()
            .filter(|order| {
                (0..order.len()).all(|index| [ROOT].iter().chain(&order[..index]).any(|&row| row == parent_of(order[index])))
            })
            .collect();
        if possible.is_empty() {
            continue;
        }
        trees += 1;
        for &number in &all {
            let parent = if number == ROOT { ROOT } else { parent_of(number) };
            let names: Vec<_> = below(number).map(|child| (child, format!("d{child}"))).collect();
            let names: Vec<Entry> = names.iter().map(|(child, name)| (*child, name.as_bytes(), DIRECTORY)).collect();
            disk.put_directory(number, parent, &names);
            disk.put(number, links(directory_inode(size), 2 + names.len() as u16));
        }
        for order in possible {
            ways += 1;
            assert_eq!(disk.build(), BUILT);
            for (index, &child) in order.iter().enumerate() {
                let slot = |number| if number == ROOT { 0 } else { 1 + order.iter().position(|&other| other == number).unwrap() };
                let parent = disk.address(slot(parent_of(child)));
                let before: Vec<_> = (0..=index).map(|slot| (disk.row(slot), disk.times(slot))).collect();
                assert_eq!(disk.discover(DIRECTORY, parent, child), Some(disk.address(index + 1)));
                assert_eq!((0..=index).map(|slot| (disk.row(slot), disk.times(slot))).collect::<Vec<_>>(), before);
                assert_eq!((disk.count(), disk.header().used), (index + 2, 0));
                // Each name takes twelve bytes.
                let place = below(parent_of(child)).position(|other| other == child).unwrap();
                let row = Row {
                    inode: child,
                    parent,
                    links: 2 + below(child).count() as u32,
                    cookie: 25 + 12 * place as u64,
                    ..disk.row(0)
                };
                assert_eq!(disk.row(index + 1), row);
            }
        }
    }
    (trees, ways)
}

#[test]
fn directories_get_rows_in_every_possible_order() {
    // There are n^(n-2) trees with n directories.
    for size in SIZES {
        assert_eq!(find_every_tree(size, &[11, 12, 13]), (16, 36));
        assert_eq!(find_every_tree(size, &[11, 12, 13, 14]), (125, 576));
    }
}

#[test]
fn a_directory_gets_a_row_only_if_all_of_it_is_good() {
    for size in SIZES {
        let disk = Disk::new(size);
        disk.put_directory(ROOT, ROOT, &[(11, b"dir", DIRECTORY)]);
        disk.put(11, directory_inode(2 * size));
        disk.put_block(11, 0, directory(size, 11, ROOT, &[(12, b"sub", DIRECTORY)]));
        disk.put_block(11, 1, entries(size, &[]));
        disk.put_directory(12, 11, &[]);
        assert_eq!(disk.build(), BUILT);
        let root = disk.address(0);
        let names = |number, parent, children: &[Entry]| Some(directory(size, number, parent, children));
        for (number, logical, block) in [
            (11, 0, names(11, 11, &[])),
            (11, 0, names(11, ROOT, &[(11, b"cycle", DIRECTORY)])),
            (11, 1, Some(vec![0; size])),
            (11, 1, None),
            (ROOT, 0, names(ROOT, ROOT, &[(11, b"a", DIRECTORY), (11, b"b", DIRECTORY)])),
            (ROOT, 0, names(ROOT, ROOT, &[(11, b"dir", FILE)])),
            (ROOT, 0, names(ROOT, ROOT, &[(12, b"other", DIRECTORY)])),
        ] {
            disk.with_block(number, logical, block, || {
                assert_eq!(disk.discover(DIRECTORY, root, 11), None);
                assert_eq!((disk.count(), disk.row(1)), (1, Row::default()));
            });
        }
        // No such inode, one of another kind, and a parent without a row.
        assert_eq!(disk.discover(DIRECTORY, root, 0), None);
        assert_eq!(disk.discover(DIRECTORY, root, 4001), None);
        assert_eq!(disk.discover(DIRECTORY, disk.address(1), 11), None);
        disk.with_inode(11, file_inode(size), || assert_eq!(disk.discover(DIRECTORY, root, 11), None));
        assert_eq!(disk.count(), 1);
        assert_eq!(disk.discover(DIRECTORY, root, 11), Some(disk.address(1)));
        // A second time, the row is there already.
        disk.reads();
        assert_eq!(disk.discover(DIRECTORY, root, 11), Some(disk.address(1)));
        assert_eq!(disk.reads(), []);
        assert_eq!(disk.discover(DIRECTORY, disk.address(1), 12), Some(disk.address(2)));
    }
}

#[test]
fn a_file_with_several_names_belongs_to_the_directory_where_it_was_found() {
    for size in SIZES {
        let disk = Disk::new(size);
        disk.put(ROOT, directory_inode(2 * size));
        disk.put_block(ROOT, 0, directory(size, ROOT, ROOT, &[(11, b"dir", DIRECTORY)]));
        disk.put_block(ROOT, 1, entries(size, &[(12, b"alias", FILE)]));
        disk.put_directory(11, ROOT, &[(12, b"file", FILE)]);
        disk.put(12, links(file_inode(5), 7));
        assert_eq!(disk.build(), BUILT);
        let parent = disk.discover(DIRECTORY, disk.address(0), 11).unwrap();
        for block in [None, Some(vec![0; size])] {
            disk.with_block(11, 0, block, || {
                assert_eq!(disk.discover(FILE, parent, 12), None);
                assert_eq!(disk.count(), 2);
            });
        }
        // A file cannot have more names than links.
        disk.with_inode(12, links(file_inode(5), 0), || assert_eq!(disk.discover(FILE, parent, 12), None));
        disk.reads();
        // The other directories do not matter, so they are not even read.
        disk.with_block(ROOT, 1, None, || {
            let file = Row::at(disk.discover(FILE, parent, 12).unwrap());
            assert_eq!((file.parent, file.references), (parent, 7));
            assert_ne!(file.cookie, 0);
            assert_eq!((file.size, file.data, file.kind), (5, 0, FILE));
        });
        assert!(disk.blocks_read().iter().all(|&(directory, _)| directory == 11));
    }
}

/// Fill the whole table with files. Returns the disk and the row of each file.
fn full_table(first: u32) -> (Disk, Vec<u64>) {
    let disk = Disk::new(4096);
    let names: Vec<_> = (first..first + ROWS as u32 + 1).map(|number| (number, format!("f{number}"))).collect();
    let names: Vec<Entry> = names.iter().map(|(number, name)| (*number, name.as_bytes(), FILE)).collect();
    let (first_block, others) = names.split_at(200);
    let others = others.chunks(200);
    disk.put(ROOT, directory_inode((1 + others.len()) * 4096));
    disk.put_block(ROOT, 0, directory(4096, ROOT, ROOT, first_block));
    for (block, names) in others.enumerate() {
        disk.put_block(ROOT, 1 + block as u32, entries(4096, names));
    }
    for (number, ..) in names {
        disk.put(number, file_inode(3));
    }
    assert_eq!(disk.build(), BUILT);
    let root = disk.address(0);
    let rows: Vec<_> = (first..).take(ROWS - 1).map(|number| disk.discover(FILE, root, number).unwrap()).collect();
    (disk, rows)
}

#[test]
fn a_file_from_the_disk_does_not_get_the_seals_of_the_row_before() {
    let (disk, rows) = full_table(11);
    let root = disk.address(0);
    assert_eq!(disk.reclaim(&rows[1..], 1), 1);
    // As if a sealed file from `memfd_create` had been there for a while.
    // SAFETY: the disk holds the lock of the kernel's tables.
    unsafe { kernel::ext4_user::EXT4_SEALS[1] = 0x86 };
    assert_eq!(disk.discover(FILE, root, 11), Some(rows[0]));
    // SAFETY: the row is one of the table.
    assert_eq!(unsafe { kernel::ext4_user::ext4_user_seals(rows[0]) }, 0);
}

#[test]
fn rows_of_unused_files_make_room_in_a_full_table() {
    let (disk, rows) = full_table(11);
    let root = disk.address(0);
    let (last, next) = (10 + ROWS as u32, 11 + ROWS as u32);
    assert_eq!(disk.discover(FILE, root, last), None);
    assert_eq!(disk.reclaim(&rows[..1], 2), 2);
    assert_eq!(disk.count(), ROWS);
    assert_eq!(disk.discover(FILE, root, 11), Some(rows[0]));
    assert_eq!((Row::at(rows[1]), Row::at(rows[2])), (Row::default(), Row::default()));
    assert_eq!(disk.discover(FILE, root, last), Some(rows[1]));
    // A bad inode leaves the free row free.
    disk.with_inode(next, links(file_inode(3), 0), || {
        assert_eq!(disk.discover(FILE, root, next), None);
        assert_eq!(Row::at(rows[2]), Row::default());
    });
    assert_eq!(disk.discover(FILE, root, next), Some(rows[2]));
    assert_eq!(disk.discover(FILE, root, 14), Some(rows[3]));
}

#[test]
fn a_directory_keeps_its_row_as_long_as_something_below_it() {
    let disk = Disk::new(1024);
    disk.put_directory(ROOT, ROOT, &[(11, b"one", DIRECTORY)]);
    disk.put_directory(11, ROOT, &[(12, b"two", DIRECTORY), (15, b"near", FILE)]);
    disk.put_directory(12, 11, &[(13, b"file", FILE), (14, b"link", LINK)]);
    disk.put(13, file_inode(1));
    disk.put(14, short_link(b"file"));
    disk.put(15, file_inode(1));
    assert_eq!(disk.build(), BUILT);
    let root = disk.address(0);
    let one = disk.discover(DIRECTORY, root, 11).unwrap();
    let two = disk.discover(DIRECTORY, one, 12).unwrap();
    let file = disk.discover(FILE, two, 13).unwrap();
    let link = disk.discover(LINK, two, 14).unwrap();
    let near = disk.discover(FILE, one, 15).unwrap();
    let gone = |row| Row::at(row).inode == 0;
    let free = (ROWS - 6) as u32;
    // Enough rows are free without a change.
    assert_eq!(disk.reclaim(&[], free), free);
    assert!(![one, two, file, link, near].into_iter().any(gone));
    assert_eq!(disk.reclaim(&[two, near], free + 5), free + 2);
    assert_eq!([one, two, file, link, near].map(gone), [false, false, true, true, false]);
    // A file whose contents are in memory stays.
    let kept = Row { data: 1 << 32, ..Row::at(near) };
    kept.store(near);
    assert_eq!(disk.reclaim(&[], free + 5), free + 3);
    assert_eq!([one, two, near].map(gone), [false, true, false]);
    Row { data: 0, ..kept }.store(near);
    assert_eq!(disk.reclaim(&[], free + 5), free + 5);
    assert_eq!([one, near].map(gone), [true, true]);
    assert_eq!(disk.row(0).inode, ROOT);
}

#[test]
fn a_file_found_again_still_counts_all_its_links() {
    let disk = Disk::new(4096);
    disk.put_directory(ROOT, ROOT, &[(11, b"one", DIRECTORY), (12, b"two", DIRECTORY)]);
    disk.put_directory(11, ROOT, &[(13, b"file", FILE), (14, b"link", LINK)]);
    disk.put_directory(12, ROOT, &[(13, b"alias", FILE), (14, b"alias-link", LINK)]);
    disk.put(13, file_inode(5));
    disk.put(14, short_link(b"target"));
    assert_eq!(disk.build(), BUILT);
    for _ in 0..2 {
        let one = disk.discover(DIRECTORY, disk.address(0), 11).unwrap();
        assert_eq!(Row::at(one).references, 1);
        // `/two` has no row, so its names are only known from the links.
        for (kind, number) in [(FILE, 13), (LINK, 14)] {
            assert_eq!(Row::at(disk.discover(kind, one, number).unwrap()).references, 2);
        }
        assert_eq!(disk.reclaim(&[], ROWS as u32), ROWS as u32 - 1);
        assert_eq!(Row::at(one), Row::default());
    }
}

#[test]
fn a_link_gets_a_row_only_with_a_good_target() {
    for size in SIZES {
        let disk = Disk::new(size);
        disk.put_directory(ROOT, ROOT, &[(11, b"short", LINK), (11, b"alias", LINK), (12, b"long", LINK)]);
        disk.put(11, short_link(b"file"));
        disk.put(12, link_inode(70));
        let mut target = vec![b'x'; 70];
        target.resize(size, 0);
        disk.put_block(12, 0, target);
        assert_eq!(disk.build(), BUILT);
        let root = disk.address(0);
        let fails = |number| {
            assert_eq!(disk.discover(LINK, root, number), None);
            assert_eq!((disk.count(), disk.row(1)), (1, Row::default()));
        };
        disk.with_block(12, 0, None, || fails(12));
        disk.with_block(12, 0, Some(vec![0; size]), || fails(12));
        disk.with_block(ROOT, 0, Some(directory(size, ROOT, ROOT, &[(12, b"long", FILE)])), || fails(12));
        for length in [0, 4096] {
            disk.with_inode(12, link_inode(length), || fails(12));
        }
        for length in [0, 5, 61] {
            disk.with_inode(11, sized(short_link(b"file"), length), || fails(11));
        }
        let short = disk.discover(LINK, root, 11).unwrap();
        assert_eq!(
            Row::at(short),
            Row { inode: 11, mode: 0o120777, size: 4, blocks: 0, cookie: 25, kind: LINK, references: 2, ..disk.row(0) }
        );
        assert_eq!(Row::at(disk.discover(LINK, root, 12).unwrap()).data, 0);
    }
}

#[test]
fn the_target_of_a_link_fills_the_rest_of_its_page_with_zeros() {
    for size in SIZES {
        let target = vec![b'x'; if size < 4096 { size + 10 } else { 4095 }];
        let disk = Disk::new(size);
        disk.put_directory(ROOT, ROOT, &[(11, b"short", LINK), (12, b"long", LINK)]);
        disk.put(11, short_link(b"file"));
        disk.put(12, link_inode(target.len()));
        for (logical, part) in target.chunks(size).enumerate() {
            let mut block = part.to_vec();
            block.resize(size, 0);
            disk.put_block(12, logical as u32, block);
        }
        assert_eq!(disk.build(), BUILT);
        let short = disk.discover(LINK, disk.address(0), 11).unwrap();
        let long = disk.discover(LINK, disk.address(0), 12).unwrap();
        let mut page = Page::new();
        let read = |row, page: &mut Page| {
            disk.reads();
            // SAFETY: the row is live, and the page is private.
            unsafe { kernel::ext4_original::ext4_original_symlink_target(disk.namespace(), row, at(&mut page.0)) }
        };
        let filled = |text: &[u8]| core::array::from_fn(|index| text.get(index).copied().unwrap_or(0));
        assert_eq!(read(short, &mut page), 0);
        assert_eq!(page.0, filled(b"file"));
        assert_eq!(disk.blocks_read(), []);
        assert_eq!(read(long, &mut page), 0);
        assert_eq!(page.0, filled(&target));
        let blocks = target.len().div_ceil(size) as u32;
        assert_eq!(disk.blocks_read(), (0..blocks).map(|logical| (12, logical)).collect::<Vec<_>>());
        disk.with_block(12, blocks - 1, None, || assert_eq!(read(long, &mut page), 4));
        disk.with_block(12, blocks - 1, Some(vec![0; size]), || assert_eq!(read(long, &mut page), 6));
        assert_eq!(page.1, [0xA5; 16]);
    }
}

#[test]
fn a_directory_is_checked_completely_before_a_position_in_it() {
    const GOOD: u32 = 0;
    const BROKEN: u32 = 1;
    const NO_ENTRY: u32 = 2;
    for size in SIZES {
        let disk = Disk::new(size);
        disk.put_directory(ROOT, ROOT, &[]);
        disk.put(ROOT, directory_inode(3 * size));
        let middle = directory(size, ROOT, ROOT, &[(7, b"entry", FILE)]);
        disk.put_block(ROOT, 1, middle.clone());
        disk.put_block(ROOT, 2, entries(size, &[]));
        // The kernel's own table refuses a second `.`, but this check only
        // looks at the form of the entries.
        let row = Row { inode: ROOT, size: 3 * size as u32, kind: DIRECTORY, references: 1, ..Row::default() };
        let mut row = row;
        let row = (&raw mut row) as u64;
        let mut page = Page::new();
        let mut block = |logical, cookie| {
            // SAFETY: the row is live, and the page is private.
            unsafe {
                kernel::ext4_original::ext4_original_directory_block(disk.namespace(), row, logical, at(&mut page.0), cookie)
            }
        };
        assert_eq!(block(1, 12), GOOD);
        assert_eq!(block(3, 0), BROKEN);
        assert_eq!(page.0[..size], middle);
        let check = |cookie: usize, expected, blocks: u32| {
            disk.reads();
            // SAFETY: the row is live.
            let status = unsafe {
                kernel::ext4_original::ext4_original_directory_validate(disk.namespace(), row, cookie as u64)
            };
            assert_eq!(status, expected, "{cookie}");
            assert_eq!(disk.blocks_read(), (0..blocks).map(|logical| (ROOT, logical)).collect::<Vec<_>>());
        };
        for cookie in [0, size + 12, 3 * size] {
            check(cookie, GOOD, 3);
        }
        for cookie in [size + 1, 3 * size + 1] {
            check(cookie, NO_ENTRY, 3);
        }
        disk.with_block(ROOT, 2, Some(vec![0; size]), || {
            check(0, BROKEN, 3);
            check(1, BROKEN, 3);
        });
        disk.put_hole(ROOT, 2);
        check(0, BROKEN, 3);
        disk.lose_block(ROOT, 1);
        check(0, BROKEN, 2);
    }
}

#[test]
fn the_name_of_a_file_is_read_from_one_block_of_its_parent() {
    for size in SIZES {
        let disk = Disk::new(size);
        disk.put_directory(ROOT, ROOT, &[]);
        disk.put(ROOT, directory_inode(2 * size));
        // A free entry comes first.
        let mut block = entries(size, &[(0, b"123", 0), (11, b"child", DIRECTORY)]);
        block[6] = 0;
        disk.put_block(ROOT, 1, block);
        let mut parent = Row { inode: ROOT, size: 2 * size as u32, kind: DIRECTORY, references: 1, ..Row::default() };
        let parent = (&raw mut parent) as u64;
        let child = Row { inode: 11, size: size as u32, parent, cookie: size as u64 + 13, kind: DIRECTORY, ..Row::default() };
        let mut page = Page::new();
        let mut name = |mut row: Row| {
            disk.reads();
            // SAFETY: both rows are live, and the page is private.
            let entry = unsafe {
                kernel::ext4_original::ext4_original_canonical_entry(disk.namespace(), (&raw mut row) as u64, at(&mut page.0))
            };
            let name = (entry != 0).then(|| {
                assert_eq!(entry, at(&mut page.0) + 12);
                page.0[20..25].to_vec()
            });
            (name, disk.blocks_read())
        };
        let read = vec![(ROOT, 1)];
        let found = (Some(b"child".to_vec()), read.clone());
        assert_eq!(name(child), found);
        // The disk counts, not what is in memory.
        Row { data: 8, ..Row::at(parent) }.store(parent);
        assert_eq!(name(child), found);
        assert_eq!(name(Row { inode: 12, ..child }), (None, read.clone()));
        for (offset, reads) in [(17, &read), (1, &read), (size as u64 + 1, &vec![])] {
            assert_eq!(name(Row { cookie: size as u64 + offset, ..child }), (None, reads.clone()));
        }
        assert_eq!(name(Row { cookie: 0, ..child }), (None, vec![]));
        for block in [Some(vec![0; size]), None] {
            disk.with_block(ROOT, 1, block, || assert_eq!(name(child), (None, read.clone())));
        }
        disk.put_hole(ROOT, 1);
        assert_eq!(name(child), (None, read));
    }
}

/// Bring the contents of a row into memory of `capacity` bytes. Returns the
/// result and the memory.
fn fill(disk: &Disk, row: Row, capacity: usize) -> (i64, Vec<u8>) {
    let mut memory = vec![0xA5; capacity + 16];
    let mut row = row;
    let address = (&raw mut row) as u64;
    disk.reads();
    // SAFETY: the row is live, and the memory is that large.
    let result = unsafe {
        kernel::ext4_rows::ext4_materialize_snapshot_row(disk.namespace(), address, at(&mut memory[..]), capacity as u64)
    };
    assert_eq!(Row::at(address).data, if result == 0 { at(&mut memory[..]) } else { 0 });
    assert_eq!(memory.split_off(capacity), [0xA5; 16]);
    (result, memory)
}

#[test]
fn contents_are_in_memory_only_after_a_complete_read() {
    const EIO: i64 = -5;
    const ENOSPC: i64 = -28;
    for size in SIZES {
        let disk = Disk::new(size);
        let (first, second) = (directory(size, 11, ROOT, &[]), entries(size, &[(12, b"name", FILE)]));
        disk.put(11, directory_inode(2 * size));
        disk.put_block(11, 0, first.clone());
        disk.put_block(11, 1, second.clone());
        let row = Row { inode: 11, size: 2 * size as u32, kind: DIRECTORY, references: 1, ..Row::default() };
        let both = vec![(11, 0), (11, 1)];
        assert_eq!(fill(&disk, row, 2 * size - 1).0, ENOSPC);
        assert_eq!(disk.reads(), []);
        for spare in [0, 16] {
            let expected = [&first[..], &second, &vec![0; spare]].concat();
            assert_eq!(fill(&disk, row, 2 * size + spare), (0, expected));
            assert_eq!(disk.blocks_read(), both);
        }
        for block in [Some(vec![0; size]), None] {
            disk.with_block(11, 1, block, || {
                assert_eq!(fill(&disk, row, 2 * size).0, EIO);
                assert_eq!(disk.blocks_read(), both);
            });
        }
        for inode in [directory_inode(size), file_inode(2 * size)] {
            disk.with_inode(11, inode, || assert_eq!(fill(&disk, row, 2 * size).0, EIO));
        }
        assert_eq!(fill(&disk, Row { size: 0, ..row }, size).0, EIO);
        assert_eq!(fill(&disk, Row { inode: 12, ..row }, 2 * size).0, EIO);
        assert_eq!(fill(&disk, Row { inode: 4001, ..row }, 2 * size).0, EIO);
        disk.put_hole(11, 1);
        assert_eq!(fill(&disk, row, 2 * size).0, EIO);

        disk.put(11, file_inode(size + 3));
        disk.put_block(11, 0, vec![b'A'; size]);
        disk.put_block(11, 1, vec![b'B'; size]);
        let row = Row { size: size as u32 + 3, kind: FILE, ..row };
        assert_eq!(fill(&disk, row, size).0, EIO);
        assert_eq!(disk.reads(), []);
        disk.with_block(11, 1, None, || {
            assert_eq!(fill(&disk, row, 2 * size).0, EIO);
            assert_eq!(disk.blocks_read(), both);
        });
        let expected = [&vec![b'A'; size][..], b"BBB", &vec![0; size - 3]].concat();
        assert_eq!(fill(&disk, row, 2 * size), (0, expected));
        assert_eq!(fill(&disk, Row { kind: LINK, ..row }, 2 * size).0, EIO);
    }
}

#[test]
fn a_file_is_read_only_while_the_disk_still_agrees_with_its_row() {
    const SIZE: usize = 1024;
    let disk = Disk::new(SIZE);
    disk.put(11, file_inode(SIZE + 5));
    disk.put_block(11, 0, vec![b'A'; SIZE]);
    disk.put_block(11, 1, vec![b'B'; SIZE]);
    let row = Row { inode: 11, size: SIZE as u32 + 5, kind: FILE, ..Row::default() };
    let read = |mut row: Row| {
        let mut buffer = [0xA5; 16];
        disk.reads();
        // SAFETY: the row is live, and the buffer has room for ten bytes.
        let result = unsafe {
            kernel::ext4_rows::ext4_read_original_range(
                disk.namespace(), (&raw mut row) as u64, SIZE as u64 - 2, 10, at(&mut buffer),
            )
        };
        let length = result.max(0) as usize;
        assert!(buffer[length..].iter().all(|&byte| byte == 0xA5));
        ((result >= 0).then(|| buffer[..length].to_vec()), disk.reads())
    };
    let whole = vec![Read::Inode(11), Read::Block(11, 0), Read::Block(11, 1)];
    assert_eq!(read(row), (Some(b"AABBBBB".to_vec()), whole.clone()));
    assert_eq!(read(Row { size: SIZE as u32, ..row }), (None, vec![Read::Inode(11)]));
    assert_eq!(read(Row { kind: DIRECTORY, ..row }), (None, vec![]));
    assert_eq!(read(Row { inode: 4001, ..row }), (None, vec![]));
    assert_eq!(read(Row { inode: 12, ..row }), (None, vec![Read::Inode(12)]));
    disk.with_block(11, 1, None, || assert_eq!(read(row), (Some(b"AA".to_vec()), whole)));
    disk.with_inode(11, directory_inode(SIZE + 5), || assert_eq!(read(row), (None, vec![Read::Inode(11)])));
}

#[test]
fn a_part_of_a_file_can_have_holes_and_lie_at_its_very_end() {
    for size in SIZES {
        let disk = Disk::new(size);
        let limit = (size as u64) << 32;
        disk.put_block(11, 0, vec![b'A'; size]);
        disk.put_hole(11, 1);
        disk.put_block(11, 2, vec![b'B'; size]);
        disk.put_block(11, u32::MAX, vec![b'C'; size]);
        let read = |length: u64, offset: u64, count: usize| {
            disk.put(11, sized(file_inode(0), length));
            // SAFETY: this is the reader that the header names.
            let inode = unsafe {
                core::mem::transmute::<u64, extern "sysv64" fn(u32) -> u64>(disk.header().read_inode)
            }(11);
            let mut buffer = vec![0xA5; count + 16];
            disk.reads();
            // SAFETY: the inode is in memory, and the buffer is large enough.
            let result = unsafe {
                kernel::ext4_rows::read_file_range(disk.namespace(), inode, offset, count as u64, at(&mut buffer[..]))
            };
            let rest = buffer.split_off(result.max(0) as usize);
            assert!(rest.iter().all(|&byte| byte == 0xA5));
            let blocks: Vec<_> = disk.blocks_read().into_iter().map(|(_, logical)| logical).collect();
            ((result >= 0).then_some(buffer), blocks)
        };
        let across = [&b"AA"[..], &vec![0; size], b"BBB"].concat();
        let (length, block) = (limit - 3, size as u64);
        assert_eq!(read(length, block - 2, size + 5), (Some(across), vec![0, 1, 2]));
        assert_eq!(read(length, limit - 9, 40), (Some(b"CCCCCC".to_vec()), vec![u32::MAX]));
        assert_eq!(read(length, limit - 3, 20), (Some(vec![]), vec![]));
        assert_eq!(read(length, 0, 0), (Some(vec![]), vec![]));
        assert_eq!(read(length, 3 * block, 5), (None, vec![3]));
        assert_eq!(read(length, 3 * block - 2, 5), (Some(b"BB".to_vec()), vec![2, 3]));
        // A broken inode can claim more than there are numbers for blocks.
        assert_eq!(read(limit + 2, limit - 1, 3), (None, vec![]));
        assert_eq!(read(limit + 2, limit, 1), (None, vec![]));
    }
}
