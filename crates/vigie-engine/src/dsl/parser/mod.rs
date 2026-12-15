mod blocks;
mod maps;
mod predicate;
mod scanner;

use super::model::{Dedupe, Engine, Example, Pred, RuleDef, Variant};
use crate::language::Language;
use maps::{parse_category, parse_severity};
use scanner::Parser;

pub fn parse_rule(src: &str) -> Result<RuleDef, String> {
    let mut p = Parser::new(src);
    p.ws();
    match p.ident()?.as_str() {
        "rule" => {}
        other => return Err(format!("expected 'rule', got '{other}'")),
    }
    let id = p.ident()?;
    let mut body = Body::default();
    p.ws();
    // `[cat/sev]` is optional — it may instead live in a `meta { … }` block.
    if p.peek() == Some('[') {
        p.consume('[')?;
        body.category = Some(parse_category(&p.ident()?)?);
        p.ws();
        p.consume('/')?;
        body.severity = Some(parse_severity(&p.ident()?)?);
        p.ws();
        p.consume(']')?;
    }
    p.ws();
    p.consume('{')?;
    loop {
        p.ws();
        if p.eat('}') {
            break;
        }
        let kw = p.ident()?;
        body.directive(&mut p, &kw, &id)?;
    }
    body.finish(id)
}

/// Directives lues dans le corps d'une règle.
#[derive(Default)]
struct Body {
    category: Option<crate::category::Category>,
    severity: Option<crate::types::Severity>,
    message: String,
    dedupe: Dedupe,
    shared: Option<Pred>,
    variants: Vec<Variant>,
    metric_key: Option<String>,
    analyzer_key: Option<String>,
    th_default: Option<usize>,
    th_per_lang: Vec<(Language, usize)>,
    examples: Vec<Example>,
    context: Option<Engine>,
}

impl Body {
    fn directive(&mut self, p: &mut Parser<'_>, kw: &str, id: &str) -> Result<(), String> {
        use super::model::Target;
        match kw {
            "message" => self.message = p.string()?,
            "dedupe" => self.dedupe = parse_dedupe(&p.ident()?)?,
            // legacy precise form / new form
            "where" | "when" => self.shared = Some(p.predicate()?),
            "lang" => self.variants.push(p.lang_block(id)?),
            "metric" => self.metric_key = Some(p.ident()?),
            "builtin" | "use" => self.analyzer_key = Some(p.ident()?),
            "threshold" => p.threshold(&mut self.th_default, &mut self.th_per_lang)?,
            // meta block: type / severity / message
            "meta" => p.meta_block(&mut self.category, &mut self.severity, &mut self.message)?,
            // match: either a block `match { <lang>: forme … }` or one line `match <langs>: forme`
            "match" | "find" => self.matches(p, id)?,
            "measure" => {
                let (key, default, per_lang) = p.measure()?;
                self.metric_key = Some(key);
                self.th_default = Some(default);
                self.th_per_lang = per_lang;
            }
            // context rules: match the file path / git branch / commit message
            "path" => self.context = Some(p.context_rule(Target::Path)?),
            "branch" => self.context = Some(p.context_rule(Target::Branch)?),
            "commit" => self.context = Some(p.context_rule(Target::Commit)?),
            // tests block (new) / examples block (legacy) — same semantics
            "tests" => self.examples = p.tests_block()?,
            "examples" => self.examples = p.examples_block()?,
            other => return Err(format!("unexpected directive '{other}' in rule '{id}'")),
        }
        Ok(())
    }

    fn matches(&mut self, p: &mut Parser<'_>, id: &str) -> Result<(), String> {
        p.ws();
        if p.peek() == Some('{') {
            self.variants.extend(p.match_block(id)?);
        } else {
            self.variants.push(p.find_block(id)?);
        }
        Ok(())
    }

    fn finish(mut self, id: String) -> Result<RuleDef, String> {
        let engine = match self.context.take() {
            Some(ctx) => ctx,
            None => self.engine(&id)?,
        };
        let category = self
            .category
            .ok_or_else(|| format!("rule '{id}' has no category ([cat/sev] or meta.type)"))?;
        let severity = self
            .severity
            .ok_or_else(|| format!("rule '{id}' has no severity ([cat/sev] or meta.severity)"))?;
        Ok(RuleDef {
            id,
            category,
            severity,
            message: self.message,
            dedupe: self.dedupe,
            engine,
            examples: self.examples,
        })
    }

    fn engine(&mut self, id: &str) -> Result<Engine, String> {
        if let Some(key) = self.metric_key.take() {
            return Ok(Engine::Metric {
                key,
                default: self.th_default,
                per_lang: std::mem::take(&mut self.th_per_lang),
            });
        }
        if let Some(key) = self.analyzer_key.take() {
            return Ok(Engine::Analyzer { key });
        }
        if self.variants.is_empty() {
            return Err(format!("rule '{id}' has no lang block / metric / analyzer"));
        }
        if self.message.is_empty() {
            return Err(format!("query rule '{id}' has no message"));
        }
        Ok(Engine::Query {
            shared: self.shared.take(),
            variants: std::mem::take(&mut self.variants),
        })
    }
}

fn parse_dedupe(kw: &str) -> Result<Dedupe, String> {
    match kw {
        "line" => Ok(Dedupe::Line),
        "linecol" => Ok(Dedupe::LineCol),
        "none" => Ok(Dedupe::None),
        other => Err(format!("unknown dedupe '{other}'")),
    }
}
