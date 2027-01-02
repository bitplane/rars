use rars::{Archive, Builder, ParsedFile, ReadOptions, Result, RewriteMode};

pub trait Rewriting {
    fn rewrite(&self, password: Option<&[u8]>, mode: RewriteMode) -> Result<Builder>;

    fn rewrite_issues(&self) -> Vec<String>;

    fn kept_settings(&self, password: Option<&[u8]>) -> Result<Builder> {
        let mut builder = self.rewrite(password, RewriteMode::Keep)?;
        let ids: Vec<_> = builder.member_ids().collect();
        builder.remove_by_ids(&ids)?;
        Ok(builder)
    }
}

impl Rewriting for ParsedFile {
    fn rewrite(&self, password: Option<&[u8]>, mode: RewriteMode) -> Result<Builder> {
        let options = match password {
            Some(password) => ReadOptions::new().password(password.to_vec()),
            None => ReadOptions::new(),
        };
        Archive::from_parsed(self.clone(), options)?.rewrite(mode)
    }

    fn rewrite_issues(&self) -> Vec<String> {
        let archive = Archive::from_parsed(self.clone(), ReadOptions::new()).unwrap();
        archive.rewrite_preservation_issues()
    }
}
