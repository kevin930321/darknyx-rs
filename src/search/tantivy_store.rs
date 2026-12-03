use anyhow::Result;
use std::collections::HashSet;
use std::path::Path;
use std::sync::Mutex;
use tantivy::collector::{Count, TopDocs};
use tantivy::directory::MmapDirectory;
use tantivy::query::{AllQuery, BooleanQuery, Occur, Query, QueryParser, TermQuery};
use tantivy::schema::{
    Field, IndexRecordOption, Schema, Value, INDEXED, STORED, STRING, TEXT,
};
use tantivy::snippet::SnippetGenerator;
use tantivy::{doc, Index, IndexReader, IndexWriter, ReloadPolicy, Term};

#[derive(Debug, Clone)]
pub struct IndexedPageDoc {
    pub page_id: u64,
    pub url: String,
    pub domain: String,
    pub title: String,
    pub body_text: String,
    pub content_category: String,
    pub language: String,
    pub dup_group: Option<String>,
    pub keywords: String,
}

#[derive(Debug, Clone)]
pub struct TantivySearchHit {
    pub page_id: u64,
    pub snippet_html: String,
}

pub struct TantivyStore {
    index: Index,
    reader: IndexReader,
    writer: Mutex<IndexWriter>,
    f_page_id: Field,
    f_url: Field,
    f_domain: Field,
    f_title: Field,
    f_body: Field,
    f_category: Field,
    f_language: Field,
    f_dup_group: Field,
    f_keywords: Field,
}

impl TantivyStore {
    fn build_schema() -> (
        Schema,
        Field,
        Field,
        Field,
        Field,
        Field,
        Field,
        Field,
        Field,
        Field,
    ) {
        let mut sb = Schema::builder();
        let f_page_id = sb.add_u64_field("page_id", INDEXED | STORED);
        let f_url = sb.add_text_field("url", STRING | STORED);
        let f_domain = sb.add_text_field("domain", STRING | STORED);
        let f_title = sb.add_text_field("title", TEXT | STORED);
        let f_body = sb.add_text_field("body_text", TEXT | STORED);
        let f_category = sb.add_text_field("content_category", STRING | STORED);
        let f_language = sb.add_text_field("language", STRING | STORED);
        let f_dup_group = sb.add_text_field("dup_group", STRING | STORED);
        let f_keywords = sb.add_text_field("keywords", TEXT | STORED);
        (
            sb.build(),
            f_page_id,
            f_url,
            f_domain,
            f_title,
            f_body,
            f_category,
            f_language,
            f_dup_group,
            f_keywords,
        )
    }

    pub fn open_or_create(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir)?;
        let (schema, f_page_id, f_url, f_domain, f_title, f_body, f_category, f_language, f_dup_group, f_keywords) =
            Self::build_schema();
        let mmap_dir = MmapDirectory::open(dir)?;
        let index = Index::open_or_create(mmap_dir, schema)?;
        Self::from_index(
            index,
            f_page_id,
            f_url,
            f_domain,
            f_title,
            f_body,
            f_category,
            f_language,
            f_dup_group,
            f_keywords,
        )
    }

    #[cfg(test)]
    pub fn open_in_ram() -> Result<Self> {
        let (schema, f_page_id, f_url, f_domain, f_title, f_body, f_category, f_language, f_dup_group, f_keywords) =
            Self::build_schema();
        let index = Index::create_in_ram(schema);
        Self::from_index(
            index,
            f_page_id,
            f_url,
            f_domain,
            f_title,
            f_body,
            f_category,
            f_language,
            f_dup_group,
            f_keywords,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn from_index(
        index: Index,
        f_page_id: Field,
        f_url: Field,
        f_domain: Field,
        f_title: Field,
        f_body: Field,
        f_category: Field,
        f_language: Field,
        f_dup_group: Field,
        f_keywords: Field,
    ) -> Result<Self> {
        let writer = index.writer(25_000_000)?;
        let reader = index
            .reader_builder()
            .reload_policy(ReloadPolicy::Manual)
            .try_into()?;
        Ok(Self {
            index,
            reader,
            writer: Mutex::new(writer),
            f_page_id,
            f_url,
            f_domain,
            f_title,
            f_body,
            f_category,
            f_language,
            f_dup_group,
            f_keywords,
        })
    }

    pub fn num_docs(&self) -> u64 {
        let searcher = self.reader.searcher();
        searcher.num_docs()
    }

    pub fn upsert_batch(&self, docs: &[IndexedPageDoc]) -> Result<()> {
        if docs.is_empty() {
            return Ok(());
        }
        let mut writer = self.writer.lock().expect("tantivy writer mutex poisoned");
        for d in docs {
            writer.delete_term(Term::from_field_text(self.f_url, &d.url));
            let dup = d.dup_group.as_deref().unwrap_or("");
            writer.add_document(doc!(
                self.f_page_id => d.page_id,
                self.f_url => d.url.as_str(),
                self.f_domain => d.domain.as_str(),
                self.f_title => d.title.as_str(),
                self.f_body => d.body_text.as_str(),
                self.f_category => d.content_category.as_str(),
                self.f_language => d.language.as_str(),
                self.f_dup_group => dup,
                self.f_keywords => d.keywords.as_str(),
            ))?;
        }
        writer.commit()?;
        drop(writer);
        self.reader.reload()?;
        Ok(())
    }

    pub fn delete_domains(&self, hosts: &[String]) -> Result<()> {
        if hosts.is_empty() {
            return Ok(());
        }
        let mut writer = self.writer.lock().expect("tantivy writer mutex poisoned");
        for host in hosts {
            writer.delete_term(Term::from_field_text(self.f_domain, host));
        }
        writer.commit()?;
        drop(writer);
        self.reader.reload()?;
        Ok(())
    }

    pub fn search(
        &self,
        q_text: &str,
        category: Option<&str>,
        domain: Option<&str>,
        clone: Option<&str>,
        suppressed_hosts: &HashSet<String>,
        limit: usize,
        offset: usize,
    ) -> Result<(usize, Vec<TantivySearchHit>)> {
        let searcher = self.reader.searcher();
        let mut clauses: Vec<(Occur, Box<dyn Query>)> = Vec::new();

        let trimmed_q = q_text.trim();
        let mut highlight_query: Option<Box<dyn Query>> = None;

        if !trimmed_q.is_empty() {
            let mut parser = QueryParser::for_index(
                &self.index,
                vec![self.f_title, self.f_body, self.f_keywords, self.f_domain],
            );
            parser.set_conjunction_by_default();
            let parsed = parser.parse_query(trimmed_q).unwrap_or_else(|_| {
                let escaped = trimmed_q
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                parser
                    .parse_query_lenient(&escaped)
                    .0
            });
            let parsed_for_snippet = parser.parse_query_lenient(trimmed_q).0;
            highlight_query = Some(parsed_for_snippet);
            clauses.push((Occur::Must, parsed));
        } else {
            clauses.push((Occur::Must, Box::new(AllQuery)));
        }

        if let Some(cat) = category {
            clauses.push((
                Occur::Must,
                Box::new(TermQuery::new(
                    Term::from_field_text(self.f_category, cat),
                    IndexRecordOption::Basic,
                )),
            ));
        }

        if let Some(dom) = domain {
            clauses.push((
                Occur::Must,
                Box::new(TermQuery::new(
                    Term::from_field_text(self.f_domain, dom),
                    IndexRecordOption::Basic,
                )),
            ));
        }

        if let Some(code) = clone {
            clauses.push((
                Occur::Must,
                Box::new(TermQuery::new(
                    Term::from_field_text(self.f_dup_group, code),
                    IndexRecordOption::Basic,
                )),
            ));
        }

        for host in suppressed_hosts {
            clauses.push((
                Occur::MustNot,
                Box::new(TermQuery::new(
                    Term::from_field_text(self.f_domain, host),
                    IndexRecordOption::Basic,
                )),
            ));
        }

        let bool_query = BooleanQuery::new(clauses);
        let (top_docs, total) =
            searcher.search(&bool_query, &(TopDocs::with_limit(limit).and_offset(offset), Count))?;

        let snippet_gen = match highlight_query {
            Some(ref hq) => SnippetGenerator::create(&searcher, &**hq, self.f_body).ok(),
            None => None,
        };

        let mut hits = Vec::with_capacity(top_docs.len());
        for (_score, doc_addr) in top_docs {
            let retrieved = searcher.doc::<tantivy::TantivyDocument>(doc_addr)?;
            let page_id = retrieved
                .get_first(self.f_page_id)
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let body_val = retrieved
                .get_first(self.f_body)
                .and_then(|v| v.as_str())
                .unwrap_or("");

            let snippet_html = if let Some(ref gen) = snippet_gen {
                let snip_obj = gen.snippet_from_doc(&retrieved);
                let frag = snip_obj.fragment();
                if frag.is_empty() {
                    truncate_snippet(body_val, 260)
                } else {
                    let mut out = String::with_capacity(frag.len() + 32);
                    let mut cursor = 0;
                    for range in snip_obj.highlighted() {
                        let start = range.start.min(frag.len());
                        let end = range.end.min(frag.len());
                        if start > cursor {
                            out.push_str(&frag[cursor..start]);
                        }
                        if end > start {
                            out.push_str("<em>");
                            out.push_str(&frag[start..end]);
                            out.push_str("</em>");
                        }
                        cursor = end;
                    }
                    if cursor < frag.len() {
                        out.push_str(&frag[cursor..]);
                    }
                    out
                }
            } else {
                truncate_snippet(body_val, 260)
            };

            hits.push(TantivySearchHit {
                page_id,
                snippet_html,
            });
        }

        Ok((total, hits))
    }
}

pub fn truncate_snippet(text: &str, max_chars: usize) -> String {
    let mut chars = text.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{head}…")
    } else {
        head
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tantivy_search_and_deletion() {
        let store = TantivyStore::open_in_ram().unwrap();
        store
            .upsert_batch(&[
                IndexedPageDoc {
                    page_id: 1,
                    url: "http://good.onion/".into(),
                    domain: "good.onion".into(),
                    title: "Proton Mail Onion Portal".into(),
                    body_text: "Encrypted email over Tor with PGP verification".into(),
                    content_category: "legitimate-mirror".into(),
                    language: "en".into(),
                    dup_group: None,
                    keywords: "email pgp privacy".into(),
                },
                IndexedPageDoc {
                    page_id: 2,
                    url: "http://bad.onion/".into(),
                    domain: "bad.onion".into(),
                    title: "Flagged Test".into(),
                    body_text: "Encrypted email test".into(),
                    content_category: "csam".into(),
                    language: "en".into(),
                    dup_group: None,
                    keywords: "flagged".into(),
                },
            ])
            .unwrap();

        let suppressed = HashSet::from(["bad.onion".to_string()]);
        let (total, hits) = store
            .search("encrypted", None, None, None, &HashSet::new(), 20, 0)
            .unwrap();
        assert_eq!(total, 2);

        // The suppression hook stays wired but, with an empty set, hides nothing.
        let (with_hook, _) = store
            .search("encrypted", None, None, None, &suppressed, 20, 0)
            .unwrap();
        assert_eq!(with_hook, 1);
        assert!(hits.iter().all(|h| h.snippet_html.contains("Encrypted") || h.snippet_html.contains("encrypted")));

        store.delete_domains(&["good.onion".to_string()]).unwrap();
        let (after_del, _) = store
            .search("encrypted", None, None, None, &HashSet::new(), 20, 0)
            .unwrap();
        assert_eq!(after_del, 1);
    }
}
