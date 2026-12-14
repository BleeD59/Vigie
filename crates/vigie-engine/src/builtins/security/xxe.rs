use std::sync::LazyLock;

use regex::Regex;
use tree_sitter::Tree;

use crate::category::Category;
use crate::helpers::ast_query;
use crate::language::Language;
use crate::types::{FnRule, Issue, Severity};

pub const META: FnRule = FnRule {
    name: "xxe",
    category: Category::Security,
    check,
};

const MSG: &str = "XXE possible : un parseur XML est créé sans désactiver les DTD / entités \
    externes — désactive la résolution du doctype et des entités externes (ou utilise un parseur \
    durci/defused)";

// Java: instantiation of an XML parser factory…
static JAVA_PARSER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactor",
        r"y|SchemaFactory|XMLReaderFactory)\s*\.\s*newInstance|new\s+(?:SAXReader|SAXBuild",
        r"er)\s*\(",
    ))
    .unwrap()
});
// …unless the file hardens it somewhere.
static JAVA_HARDENED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)disallow-doctype-decl|FEATURE_SECURE_PROCESSING|external-general-entities|ex",
        r"ternal-parameter-entities|ACCESS_EXTERNAL_(?:DTD|SCHEMA)|setExpandEntityReferenc",
        r"es\s*\(\s*false|XMLConstants",
    ))
    .unwrap()
});

// Python: lxml/etree configured to resolve entities, or a SAX parser with
// external entities turned on (`setFeature(feature_external_ges, True)`).
static PY_INSECURE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"resolve_entities\s*=\s*True|no_network\s*=\s*False|load_dtd\s*=\s*True|setFeatur",
        r"e\s*\(\s*[\w.]*feature_external_[gp]es\s*,\s*(?:True|1)\s*\)",
    ))
    .unwrap()
});

pub fn check(code: &str, tree: Option<&Tree>, language: Language) -> Vec<Issue> {
    let flag = |line, column| Issue {
        rule: META.name.to_string(),
        category: Category::Security,
        severity: Severity::Error,
        message: MSG.to_string(),
        line,
        column,
    };

    let mut issues = match language {
        Language::Java => {
            if JAVA_HARDENED.is_match(code) {
                Vec::new()
            } else {
                ast_query(
                    tree,
                    code,
                    language,
                    "(method_invocation) @match",
                    |t, l, c| {
                        if JAVA_PARSER.is_match(t) {
                            vec![flag(l, c)]
                        } else {
                            Vec::new()
                        }
                    },
                )
                .into_iter()
                .chain(ast_query(
                    tree,
                    code,
                    language,
                    "(object_creation_expression) @match",
                    |t, l, c| {
                        if JAVA_PARSER.is_match(t) {
                            vec![flag(l, c)]
                        } else {
                            Vec::new()
                        }
                    },
                ))
                .collect()
            }
        }
        Language::Python => ast_query(tree, code, language, "(call) @match", |t, l, c| {
            if PY_INSECURE.is_match(t) {
                vec![flag(l, c)]
            } else {
                Vec::new()
            }
        }),
        _ => Vec::new(),
    };

    issues.sort_by_key(|i| (i.line, i.column));
    issues.dedup_by_key(|i| i.line);
    issues
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(code: &str) -> usize {
        let mut p = tree_sitter::Parser::new();
        p.set_language(&Language::Python.tree_sitter()).unwrap();
        let t = p.parse(code, None).unwrap();
        check(code, Some(&t), Language::Python).len()
    }

    #[test]
    fn python_sax_external_entities() {
        assert_eq!(
            n(
                "p = xml.sax.make_parser()\np.setFeature(xml.sax.handler.feature_external_ges, True)\n"
            ),
            1
        );
        assert_eq!(
            n("p = xml.sax.make_parser()\np.setFeature(feature_external_ges, False)\n"),
            0
        );
        assert_eq!(n("p = etree.XMLParser(resolve_entities=True)\n"), 1);
        assert_eq!(n("p = etree.XMLParser(resolve_entities=False)\n"), 0);
    }
}
