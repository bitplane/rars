use rars::output_links::member_meta;
use rars::{
    ArchiveMember, ExtractedEntryMeta, ExtractedLink, ExtractionDecision, MemberSink, ReadOptions,
    Result,
};
use std::io::Write;

pub fn password(password: Option<&[u8]>) -> ReadOptions<'_> {
    match password {
        Some(password) => ReadOptions::new().password(password),
        None => ReadOptions::new(),
    }
}

pub fn writers(
    mut open: impl FnMut(&ExtractedEntryMeta) -> Result<Box<dyn Write>>,
) -> impl MemberSink {
    move |member: &ArchiveMember| open(&member_meta(member)).map(ExtractionDecision::Extract)
}

struct WithLinks<O, L>(O, L);

impl<O, L> MemberSink for WithLinks<O, L>
where
    O: FnMut(&ExtractedEntryMeta) -> Result<Box<dyn Write>>,
    L: FnMut(&ExtractedEntryMeta, ExtractedLink<'_>) -> Result<()>,
{
    fn member(&mut self, member: &ArchiveMember) -> Result<ExtractionDecision> {
        (self.0)(&member_meta(member)).map(ExtractionDecision::Extract)
    }

    fn link(&mut self, member: &ArchiveMember, link: ExtractedLink<'_>) -> Result<()> {
        (self.1)(&member_meta(member), link)
    }
}

pub fn with_links(
    open: impl FnMut(&ExtractedEntryMeta) -> Result<Box<dyn Write>>,
    link: impl FnMut(&ExtractedEntryMeta, ExtractedLink<'_>) -> Result<()>,
) -> impl MemberSink {
    WithLinks(open, link)
}

#[cfg(feature = "write")]
pub fn read(archive: &rars::Archive<'_>, name: &[u8]) -> Result<Option<Vec<u8>>> {
    let named = archive
        .members()?
        .iter()
        .rfind(|member| member.meta.name == name && member.meta.has_payload());
    named.map(|member| archive.read(member)).transpose()
}

#[cfg(feature = "write")]
pub fn read_at(archive: &rars::Archive<'_>, index: usize) -> Result<Vec<u8>> {
    archive.read(&archive.members()?[index])
}
