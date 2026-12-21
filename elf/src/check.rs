//! Проверка разбора и плана загрузки ELF на произвольных байтах: фаззер
//! (`elf/fuzz`) ищет паники и нарушения инвариантов на испорченных файлах.

use crate::image::image;
use crate::load::{self, PAGE, PT_DYNAMIC, USER_END};
use crate::parse;

const PIE_BASE: u64 = 0x5555_5555_4000;

pub fn run(data: &[u8]) {
    let _ = image(data);
    let Ok(header) = parse(data) else {
        return;
    };
    let _ = load::span(&header);
    if let Ok(Some(path)) = load::interp(data, &header) {
        assert!(!path.as_bytes().contains(&0));
    }
    for bias in [0, PIE_BASE] {
        if let Ok(address) = load::entry(header.entry, bias, USER_END) {
            assert!(address < USER_END);
        }
        let Ok(plan) = load::layout(data, &header, bias) else {
            continue;
        };
        assert_eq!(plan.end % PAGE, 0);
        assert!(plan.end <= USER_END);
        for seg in &plan.segments {
            assert_eq!(seg.page_start % PAGE, 0);
            assert_eq!(seg.page_end % PAGE, 0);
            assert!(seg.page_start <= seg.vaddr && seg.vaddr < seg.page_end);
            assert!(seg.page_start < seg.page_end);
            assert!(seg.vaddr + seg.memsz <= seg.page_end);
            assert!(seg.page_end <= plan.end);
            assert_eq!(seg.offset % PAGE, seg.vaddr % PAGE);
            assert!(seg.filesz <= seg.memsz && seg.memsz > 0);
            assert_eq!(seg.file_offset, seg.offset - seg.vaddr % PAGE);
            assert_eq!(
                seg.data.len() as u64,
                seg.filesz + seg.vaddr % PAGE,
                "segment data covers its first page"
            );
        }
        let Some(dynamic) = header.phdrs.iter().find(|p| p.kind == PT_DYNAMIC) else {
            continue;
        };
        if let Ok(relocs) = load::relocations(data, &header, dynamic, bias) {
            for relocation in relocs {
                match relocation {
                    Ok(relocation) => {
                        let _ = (relocation.target, relocation.value);
                    }
                    Err(_) => break,
                }
            }
        }
    }
}
