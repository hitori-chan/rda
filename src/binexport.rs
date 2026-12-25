//! A BinExport file (`BinExport2`, a protobuf) cut to some functions.
//!
//! BinExport's plugin exports the whole database, and BinDiff matches every
//! function of the one with every function of the other. A kernelcache's
//! database holds the kernel's 21,000 beside a kext's: without their flow
//! graphs they stay what an import is, a node of the call graph the kext's
//! own functions are matched by.

const INSTRUCTION: u64 = 5;
const BASIC_BLOCK: u64 = 6;
const FLOW_GRAPH: u64 = 7;

/// A message's fields, in the file's order.
struct Fields<'a>(&'a [u8]);

/// A field's number and its value, or its bytes.
enum Value<'a> {
    Int(u64),
    Bytes(&'a [u8]),
    Fixed,
}

fn varint(b: &mut &[u8]) -> Option<u64> {
    let mut v = 0;
    for shift in (0..64).step_by(7) {
        let (&x, rest) = b.split_first()?;
        *b = rest;
        v |= u64::from(x & 0x7f) << shift;
        if x < 0x80 {
            return Some(v);
        }
    }
    None
}

impl<'a> Fields<'a> {
    /// The next field (None: the message ended); an error: it is cut short,
    /// or no protobuf.
    fn next(&mut self) -> Option<Result<(u64, Value<'a>), ()>> {
        if self.0.is_empty() {
            return None;
        }
        Some(self.read().ok_or(()))
    }

    fn read(&mut self) -> Option<(u64, Value<'a>)> {
        let tag = varint(&mut self.0)?;
        let mut take = |n: u64| {
            let (a, b) = self.0.split_at_checked(usize::try_from(n).ok()?)?;
            self.0 = b;
            Some(a)
        };
        let v = match tag & 7 {
            0 => Value::Int(varint(&mut self.0)?),
            1 => take(8).map(|_| Value::Fixed)?,
            5 => take(4).map(|_| Value::Fixed)?,
            2 => {
                let n = varint(&mut self.0)?;
                let (a, b) = self.0.split_at_checked(usize::try_from(n).ok()?)?;
                self.0 = b;
                Value::Bytes(a)
            }
            _ => return None,
        };
        Some((tag >> 3, v))
    }
}

/// The first `number` field of `message` that is a number (0 without one).
fn int(message: &[u8], number: u64) -> Option<u64> {
    let mut fields = Fields(message);
    while let Some(f) = fields.next() {
        if let (n, Value::Int(v)) = f.ok()?
            && n == number
        {
            return Some(v);
        }
    }
    Some(0)
}

/// The file without the flow graphs of the functions `wanted` doesn't
/// take, and how many it keeps; None: it isn't what BinExport writes.
pub fn keep(file: &[u8], wanted: impl Fn(u64) -> bool) -> Option<(Vec<u8>, usize)> {
    // an instruction's address is left out where the one before runs into it
    let (mut addresses, mut next) = (Vec::new(), 0);
    let mut blocks = Vec::new(); // each one's first instruction
    let mut fields = Fields(file);
    while let Some(f) = fields.next() {
        match f.ok()? {
            (INSTRUCTION, Value::Bytes(m)) => {
                let (mut at, mut size) = (None, 0);
                let mut each = Fields(m);
                while let Some(f) = each.next() {
                    match f.ok()? {
                        (1, Value::Int(v)) => at = Some(v),
                        (5, Value::Bytes(b)) => size = b.len() as u64,
                        _ => {}
                    }
                }
                let at = at.unwrap_or(next);
                addresses.push(at);
                next = at + size;
            }
            (BASIC_BLOCK, Value::Bytes(m)) => {
                let first = match Fields(m).next() {
                    Some(Ok((1, Value::Bytes(range)))) => int(range, 1)?,
                    _ => return None,
                };
                blocks.push(usize::try_from(first).ok()?);
            }
            _ => {}
        }
    }
    let (mut out, mut kept) = (Vec::with_capacity(file.len()), 0);
    let mut fields = Fields(file);
    loop {
        let start = file.len() - fields.0.len();
        let Some(f) = fields.next() else { break };
        if let (FLOW_GRAPH, Value::Bytes(m)) = f.ok()? {
            let entry = usize::try_from(int(m, 3)?).ok()?;
            if !wanted(*addresses.get(*blocks.get(entry)?)?) {
                continue;
            }
            kept += 1;
        }
        out.extend_from_slice(&file[start..file.len() - fields.0.len()]);
    }
    Some((out, kept))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(number: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![number << 3 | 2, u8::try_from(body.len()).unwrap()];
        out.extend(body);
        out
    }

    #[test]
    fn functions_by_their_entrys_address() {
        // two functions: at 0x10 (two instructions, the second's address left
        // out), and at 0x14, whose block starts at the third
        let insn = |address: Option<u8>| {
            let mut m = address.map_or(vec![], |a| vec![1 << 3, a]);
            m.extend(message(5, &[0; 4]));
            message(5, &m)
        };
        let block = |begin: u8| message(6, &message(1, &[1 << 3, begin]));
        let graph = |entry: u8| message(7, &[1 << 3, entry, 3 << 3, entry]);
        let head = [message(1, b"meta"), insn(Some(0x10)), insn(None)].concat();
        let file = [
            head.clone(),
            insn(Some(0x14)),
            block(0),
            block(2),
            graph(0),
            graph(1),
            message(9, b"s"),
        ]
        .concat();
        let (all, n) = keep(&file, |_| true).unwrap();
        assert_eq!((all == file, n), (true, 2));
        let (one, n) = keep(&file, |a| a == 0x14).unwrap();
        let want = [
            head,
            insn(Some(0x14)),
            block(0),
            block(2),
            graph(1),
            message(9, b"s"),
        ]
        .concat();
        assert_eq!((one == want, n), (true, 1));
        // cut short, it is no export
        assert!(keep(&file[..file.len() - 1], |_| true).is_none());
        assert!(keep(b"SQLite format 3\0", |_| true).is_none());
    }
}
