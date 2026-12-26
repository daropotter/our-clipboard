//! Version-one revision layout. Integers are big-endian.
//!
//! Magic `OCMR` and version (5), kind (1), group ID (32), height (8), parent count and parents,
//! entropy (32), pairing request (16), pairing binding (32), group name, aliases, members, leave
//! notices, signer keys; then, outside the body, one 64-byte signature per signer. Every count and
//! text length is one byte.
use super::*;

const MAGIC: &[u8; 4] = b"OCMR";
const VERSION: u8 = 1;
const NOTICE_MAGIC: &[u8; 5] = b"OCLV\x01";

fn put_count(bytes: &mut Vec<u8>, count: usize) {
    bytes.push(u8::try_from(count).expect("validated bounds fit one byte"));
}
fn put_text(bytes: &mut Vec<u8>, text: &str) {
    put_count(bytes, text.len());
    bytes.extend(text.as_bytes());
}

pub(super) fn encode_notice(notice: &LeaveNotice) -> Vec<u8> {
    let mut bytes = NOTICE_MAGIC.to_vec();
    bytes.extend(notice.group.0);
    bytes.extend(notice.device);
    bytes.extend(notice.admitted_at.0);
    bytes.extend(notice.last_head.0);
    bytes.extend(notice.signature);
    bytes
}

/// The caller has validated the body.
pub(super) fn encode(body: &RevisionBody) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend(MAGIC);
    bytes.push(VERSION);
    bytes.push(body.kind as u8);
    bytes.extend(body.group.map_or([0; 32], |group| group.0));
    bytes.extend(body.height.to_be_bytes());
    put_count(&mut bytes, body.parents.len());
    for parent in &body.parents {
        bytes.extend(parent.0);
    }
    bytes.extend(body.entropy.unwrap_or([0; 32]));
    bytes.extend(body.pairing_request);
    bytes.extend(body.pairing_binding);
    put_text(&mut bytes, &body.name);
    put_count(&mut bytes, body.aliases.len());
    for alias in &body.aliases {
        bytes.extend(alias.0);
    }
    put_count(&mut bytes, body.members.len());
    for member in &body.members {
        bytes.extend(member.key);
        bytes.push(member.rights.to_wire());
        put_text(&mut bytes, &member.label);
    }
    put_count(&mut bytes, body.leave_notices.len());
    for notice in &body.leave_notices {
        bytes.extend(encode_notice(notice));
    }
    put_count(&mut bytes, body.signers.len());
    for signer in &body.signers {
        bytes.extend(signer);
    }
    bytes
}

struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}
impl<'a> Reader<'a> {
    fn slice(&mut self, length: usize) -> Result<&'a [u8], MembershipError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(MembershipError::InvalidEncoding)?;
        let result = self
            .bytes
            .get(self.position..end)
            .ok_or(MembershipError::InvalidEncoding)?;
        self.position = end;
        Ok(result)
    }
    fn take<const N: usize>(&mut self) -> Result<[u8; N], MembershipError> {
        self.slice(N)?
            .try_into()
            .map_err(|_| MembershipError::InvalidEncoding)
    }
    fn byte(&mut self) -> Result<u8, MembershipError> {
        Ok(self.take::<1>()?[0])
    }
    /// A list, whose count is checked against its limit before anything is allocated.
    fn list<T>(
        &mut self,
        limit: usize,
        mut item: impl FnMut(&mut Self) -> Result<T, MembershipError>,
    ) -> Result<Vec<T>, MembershipError> {
        let count = usize::from(self.byte()?);
        if count > limit {
            return Err(MembershipError::InvalidRevision);
        }
        (0..count).map(|_| item(self)).collect()
    }
    fn text(&mut self, limit: usize) -> Result<String, MembershipError> {
        let length = usize::from(self.byte()?);
        if length > limit {
            return Err(MembershipError::InvalidRevision);
        }
        std::str::from_utf8(self.slice(length)?)
            .map(str::to_owned)
            .map_err(|_| MembershipError::InvalidEncoding)
    }
    fn finish(&self) -> Result<(), MembershipError> {
        if self.position == self.bytes.len() {
            Ok(())
        } else {
            Err(MembershipError::InvalidEncoding)
        }
    }
}

fn parse_notice(reader: &mut Reader<'_>) -> Result<LeaveNotice, MembershipError> {
    if reader.take::<5>()? != *NOTICE_MAGIC {
        return Err(MembershipError::InvalidEncoding);
    }
    Ok(LeaveNotice {
        group: GroupId(reader.take()?),
        device: reader.take()?,
        admitted_at: RevisionId(reader.take()?),
        last_head: RevisionId(reader.take()?),
        signature: reader.take()?,
    })
}

fn parse(reader: &mut Reader<'_>) -> Result<RevisionBody, MembershipError> {
    if reader.take::<4>()? != *MAGIC {
        return Err(MembershipError::InvalidEncoding);
    }
    if reader.byte()? != VERSION {
        return Err(MembershipError::UnsupportedVersion);
    }
    let kind = RevisionKind::from_wire(reader.byte()?).ok_or(MembershipError::InvalidEncoding)?;
    let nonzero = |value: [u8; 32]| (value != [0; 32]).then_some(value);
    let group = nonzero(reader.take()?).map(GroupId);
    let height = u64::from_be_bytes(reader.take()?);
    let parents = reader.list(MAX_PARENTS, |r| r.take().map(RevisionId))?;
    let entropy = nonzero(reader.take()?);
    let pairing_request = reader.take()?;
    let pairing_binding = reader.take()?;
    let name = reader.text(MAX_GROUP_NAME_BYTES)?;
    let aliases = reader.list(MAX_ALIASES, |r| r.take().map(GroupId))?;
    let members = reader.list(MAX_MEMBERS, |r| {
        Ok(Member {
            key: r.take()?,
            rights: Rights::from_wire(r.byte()?).ok_or(MembershipError::InvalidRevision)?,
            label: r.text(MAX_LABEL_BYTES)?,
        })
    })?;
    let leave_notices = reader.list(MAX_LEAVE_NOTICES, parse_notice)?;
    let signers = reader.list(MAX_SIGNERS, |r| r.take())?;
    let body = RevisionBody {
        kind,
        group,
        height,
        parents,
        entropy,
        pairing_request,
        pairing_binding,
        name,
        aliases,
        members,
        leave_notices,
        signers,
    };
    body.validate()?;
    Ok(body)
}

fn start(bytes: &[u8]) -> Result<Reader<'_>, MembershipError> {
    if bytes.len() > MAX_REVISION_BYTES {
        return Err(MembershipError::TooLarge);
    }
    Ok(Reader { bytes, position: 0 })
}

/// Parsing is already strict; comparing with a new encoding guards the one-encoding rule
/// against a future parser mistake.
fn require_canonical(body: &RevisionBody, bytes: &[u8]) -> Result<(), MembershipError> {
    if encode(body) == bytes {
        Ok(())
    } else {
        Err(MembershipError::InvalidEncoding)
    }
}

pub(super) fn decode_body(bytes: &[u8]) -> Result<RevisionBody, MembershipError> {
    let mut reader = start(bytes)?;
    let body = parse(&mut reader)?;
    reader.finish()?;
    require_canonical(&body, bytes)?;
    Ok(body)
}

pub(super) fn decode_signed(
    bytes: &[u8],
) -> Result<(RevisionBody, Vec<[u8; 64]>), MembershipError> {
    let mut reader = start(bytes)?;
    let body = parse(&mut reader)?;
    let body_end = reader.position;
    let signatures = body
        .signers
        .iter()
        .map(|_| reader.take())
        .collect::<Result<_, _>>()?;
    reader.finish()?;
    require_canonical(&body, &bytes[..body_end])?;
    Ok((body, signatures))
}

/// Every field has a fixed length, so there is only one encoding.
pub(super) fn decode_notice(bytes: &[u8]) -> Result<LeaveNotice, MembershipError> {
    let mut reader = start(bytes)?;
    let notice = parse_notice(&mut reader)?;
    reader.finish()?;
    Ok(notice)
}
