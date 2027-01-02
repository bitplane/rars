use rars::{Archive, Builder, Result, RewriteMode};

pub fn kept_settings(archive: &Archive<'_>) -> Result<Builder> {
    let mut builder = archive.rewrite(RewriteMode::Keep)?;
    let ids: Vec<_> = builder.member_ids().collect();
    builder.remove_by_ids(&ids)?;
    Ok(builder)
}
