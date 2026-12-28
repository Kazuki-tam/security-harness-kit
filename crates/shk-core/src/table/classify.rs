//! What a column holds, judged by its name or by the shape of its values.
//! Everything here is deterministic.

use serde::{Deserialize, Serialize};
use shk_rules::{RuleEngineConfig, scan_content};
use std::collections::HashMap;
use std::sync::LazyLock;
use unicode_normalization::UnicodeNormalization;

use crate::policy::Severity;

/// Share of values that must be a contact address for the column to be one.
const SHAPE_THRESHOLD: f64 = 0.80;
/// Fewer values than this say nothing about a column.
const MIN_SHAPE_VALUES: usize = 3;

macro_rules! categories {
    ($($variant:ident $id:literal $severity:expr, $label:literal, $label_ja:literal;)*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
        pub enum ColumnCategory {
            $(#[serde(rename = $id)] $variant,)*
        }

        impl ColumnCategory {
            pub const ALL: &'static [Self] = &[$(Self::$variant,)*];

            pub fn id(self) -> &'static str {
                match self { $(Self::$variant => $id,)* }
            }

            /// The severity of a column finding, if the category is reported.
            pub fn severity(self) -> Option<Severity> {
                match self { $(Self::$variant => $severity,)* }
            }

            fn labels(self) -> (&'static str, &'static str) {
                match self { $(Self::$variant => ($label, $label_ja),)* }
            }
        }
    };
}

categories! {
    PersonName "pii.person_name" Some(Severity::Medium), "person names", "氏名";
    Address "pii.address" Some(Severity::Medium), "addresses", "住所";
    Email "pii.email" Some(Severity::Medium), "email addresses", "メールアドレス";
    Phone "pii.phone" Some(Severity::Medium), "phone numbers", "電話番号";
    EmployeeId "pii.employee_id" Some(Severity::Medium), "employee IDs", "社員番号";
    CustomerId "pii.customer_id" Some(Severity::Medium), "customer IDs", "顧客ID";
    Health "pii.health_information" Some(Severity::High), "health information", "健康情報";
    Financial "pii.financial_information" Some(Severity::High), "personal finances", "個人の財務情報";
    Credential "secret.credential_column" Some(Severity::High), "credentials", "認証情報";
    CustomerName "confidential.customer_name" Some(Severity::Medium), "customer names", "顧客名";
    ContractAmount "confidential.contract_amount" Some(Severity::Medium), "contract amounts", "契約金額";
    FreeText "free_text" None, "free text", "自由記述";
    NotSensitive "not_sensitive" None, "not sensitive", "対象外";
}

impl ColumnCategory {
    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|c| c.id() == id)
    }

    /// The finding kind: the part of the ID in front of the dot.
    pub fn kind(self) -> &'static str {
        self.id().split_once('.').map_or("table", |(kind, _)| kind)
    }

    /// Fixed text, never the column's own name: that can hold personal data.
    pub fn message(self) -> String {
        let (label, label_ja) = self.labels();
        format!("Column of {label} ({label_ja})")
    }
}

/// Email column names, shared with `shk pseudonymize`.
pub(crate) const EMAIL_NAMES: &[&str] = &[
    "email",
    "e-mail",
    "e_mail",
    "mail",
    "mailaddress",
    "emailaddress",
    "email_address",
    "メール",
    "メールアドレス",
    "メアド",
];

/// Phone column names, shared with `shk pseudonymize`.
pub(crate) const PHONE_NAMES: &[&str] = &[
    "phone",
    "tel",
    "telephone",
    "mobile",
    "cellphone",
    "cell",
    "phonenumber",
    "phone_number",
    "tel_no",
    "電話",
    "電話番号",
    "携帯",
    "携帯電話",
    "携帯番号",
];

/// Names in the form [`normalize_name`] gives them. Names that often mean
/// something else (`担当`, `金額`, `name`, `address`) are left out on purpose.
const DICTIONARY: &[(ColumnCategory, &[&str])] = &[
    (
        ColumnCategory::PersonName,
        &[
            "氏名",
            "名前",
            "お名前",
            "姓名",
            "本名",
            "姓",
            "担当者",
            "担当者名",
            "担当者氏名",
            "社員名",
            "社員氏名",
            "従業員名",
            "従業員氏名",
            "職員名",
            "申込者名",
            "申込者氏名",
            "契約者名",
            "契約者氏名",
            "代表者名",
            "代表者氏名",
            "患者名",
            "患者氏名",
            "会員名",
            "会員氏名",
            "受取人名",
            "氏名カナ",
            "氏名かな",
            "氏名フリガナ",
            "カナ氏名",
            "フリガナ",
            "ふりがな",
            "fullname",
            "firstname",
            "lastname",
            "middlename",
            "givenname",
            "familyname",
            "surname",
            "personname",
            "contactname",
            "contactperson",
            "employeename",
            "staffname",
            "patientname",
        ],
    ),
    (
        ColumnCategory::Address,
        &[
            "住所",
            "住所1",
            "住所2",
            "所在地",
            "現住所",
            "自宅住所",
            "本籍",
            "本籍地",
            "郵送先住所",
            "送付先住所",
            "配送先住所",
            "請求先住所",
            "勤務先住所",
            "streetaddress",
            "homeaddress",
            "postaladdress",
            "mailingaddress",
            "shippingaddress",
            "billingaddress",
            "address1",
            "address2",
            "addressline1",
            "addressline2",
        ],
    ),
    (
        ColumnCategory::Email,
        &[
            "eメール",
            "eメールアドレス",
            "メールアドレス1",
            "メールアドレス2",
            "連絡先メール",
            "連絡先メールアドレス",
            "担当者メール",
            "担当者メールアドレス",
            "contactemail",
            "workemail",
        ],
    ),
    (
        ColumnCategory::Phone,
        &[
            "電話番号1",
            "電話番号2",
            "固定電話",
            "自宅電話",
            "自宅電話番号",
            "携帯電話番号",
            "連絡先電話番号",
            "担当者電話番号",
            "mobilephone",
            "mobilenumber",
            "homephone",
            "workphone",
            "telno",
            "contactphone",
        ],
    ),
    (
        ColumnCategory::EmployeeId,
        &[
            "社員番号",
            "社員id",
            "社員コード",
            "社員no",
            "従業員番号",
            "従業員id",
            "従業員コード",
            "職員番号",
            "職員id",
            "empno",
            "empid",
            "employeeid",
            "employeeno",
            "employeenumber",
            "employeecode",
            "staffid",
        ],
    ),
    (
        ColumnCategory::CustomerId,
        &[
            "顧客id",
            "顧客番号",
            "顧客コード",
            "顧客no",
            "会員番号",
            "会員id",
            "会員no",
            "お客様番号",
            "お客様id",
            "customerid",
            "customerno",
            "customernumber",
            "customercode",
            "memberid",
            "memberno",
            "membernumber",
            "membershipnumber",
        ],
    ),
    (
        ColumnCategory::Health,
        &[
            "病歴",
            "既往歴",
            "診断名",
            "診断",
            "傷病名",
            "病名",
            "持病",
            "アレルギー",
            "服薬",
            "服用薬",
            "処方薬",
            "投薬歴",
            "通院歴",
            "障害等級",
            "障害者手帳",
            "健康診断結果",
            "健診結果",
            "休職理由",
            "diagnosis",
            "medicalhistory",
            "medicalcondition",
            "healthcondition",
            "allergies",
            "medication",
            "medications",
            "disability",
        ],
    ),
    (
        ColumnCategory::Financial,
        &[
            "年収",
            "年俸",
            "給与",
            "給与額",
            "給料",
            "月給",
            "月収",
            "基本給",
            "賞与",
            "手取り",
            "口座番号",
            "銀行口座",
            "銀行口座番号",
            "借入額",
            "借入残高",
            "負債額",
            "預金残高",
            "貯蓄額",
            "クレジットカード番号",
            "annualincome",
            "salary",
            "annualsalary",
            "monthlysalary",
            "basesalary",
            "bankaccount",
            "bankaccountnumber",
            "creditcardnumber",
        ],
    ),
    (
        ColumnCategory::Credential,
        &[
            "暗証番号",
            "パスワード",
            "初期パスワード",
            "仮パスワード",
            "ログインパスワード",
            "パスフレーズ",
            "秘密鍵",
            "シークレットキー",
            "apiキー",
            "アクセストークン",
            "認証トークン",
            "password",
            "passwd",
            "pwd",
            "loginpassword",
            "passphrase",
            "passcode",
            "apikey",
            "apisecret",
            "secretkey",
            "secretaccesskey",
            "clientsecret",
            "accesstoken",
            "refreshtoken",
            "authtoken",
            "privatekey",
        ],
    ),
    (
        ColumnCategory::CustomerName,
        &[
            "顧客名",
            "顧客名称",
            "取引先",
            "取引先名",
            "取引先名称",
            "取引先会社名",
            "クライアント名",
            "お客様名",
            "customername",
            "clientname",
        ],
    ),
    (
        ColumnCategory::ContractAmount,
        &[
            "契約金額",
            "契約額",
            "受注金額",
            "受注額",
            "発注金額",
            "発注額",
            "見積金額",
            "見積額",
            "contractamount",
            "contractvalue",
            "dealamount",
            "dealvalue",
        ],
    ),
    (
        ColumnCategory::FreeText,
        &[
            "備考",
            "備考欄",
            "メモ",
            "特記事項",
            "所見",
            "コメント",
            "自由記述",
            "自由記入欄",
            "連絡事項",
            "申し送り",
            "申し送り事項",
            "対応履歴",
            "対応内容",
            "問い合わせ内容",
            "お問い合わせ内容",
            "問合せ内容",
            "note",
            "notes",
            "memo",
            "comment",
            "comments",
            "remark",
            "remarks",
            "freetext",
        ],
    ),
];

/// A column name without the differences that do not matter: width, letter
/// case, white space, `_` and `-`.
pub fn normalize_name(name: &str) -> String {
    name.nfkc()
        .flat_map(char::to_lowercase)
        .filter(|ch| !ch.is_whitespace() && !matches!(ch, '_' | '-'))
        .collect()
}

/// Looks a name in the form of [`normalize_name`] up in the dictionary.
pub(crate) fn by_name(normalized: &str) -> Option<ColumnCategory> {
    static CATEGORIES: LazyLock<HashMap<String, ColumnCategory>> = LazyLock::new(|| {
        let contacts = [
            (ColumnCategory::Email, EMAIL_NAMES),
            (ColumnCategory::Phone, PHONE_NAMES),
        ];
        let mut categories = HashMap::new();
        for (category, names) in DICTIONARY.iter().copied().chain(contacts) {
            for name in names {
                categories.entry(normalize_name(name)).or_insert(category);
            }
        }
        categories
    });
    CATEGORIES.get(normalized).copied()
}

/// The category most of `values` show by themselves, with their share.
/// `values` must not be blank.
pub(crate) fn by_shape<S: AsRef<str>>(values: &[S]) -> Option<(ColumnCategory, f64)> {
    if values.len() < MIN_SHAPE_VALUES {
        return None;
    }
    let (mut email, mut phone, mut other) = (0usize, 0usize, 0usize);
    for value in values {
        match whole_contact(value.as_ref().trim()) {
            Some(ColumnCategory::Email) => email += 1,
            Some(_) => phone += 1,
            None => other += 1,
        }
        // Neither can reach the threshold any more.
        if other as f64 > values.len() as f64 * (1.0 - SHAPE_THRESHOLD) + 1.0 {
            return None;
        }
    }
    [
        (ColumnCategory::Email, email),
        (ColumnCategory::Phone, phone),
    ]
    .into_iter()
    .map(|(category, hits)| (category, hits as f64 / values.len() as f64))
    .find(|(_, share)| *share >= SHAPE_THRESHOLD)
}

/// Email or phone when a rule matches the value from end to end.
fn whole_contact(value: &str) -> Option<ColumnCategory> {
    // Running the rules on every cell of a table would be slow, and most
    // values cannot match.
    let category = if value.contains('@') {
        ColumnCategory::Email
    } else if value.chars().filter(|ch| ch.is_numeric()).count() >= 9
        && !value.chars().any(char::is_alphabetic)
    {
        ColumnCategory::Phone
    } else {
        return None;
    };
    let config = RuleEngineConfig {
        secrets: false,
        env: false,
        ai_context: false,
        ..RuleEngineConfig::default()
    };
    scan_content(value, "column.csv", &config)
        .iter()
        .any(|m| {
            m.matched_text == value
                && match category {
                    ColumnCategory::Email => m.rule_id == "pii.email",
                    _ => matches!(m.rule_id, "pii.ja.phone" | "pii.en.phone"),
                }
        })
        .then_some(category)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn category(name: &str) -> Option<ColumnCategory> {
        by_name(&normalize_name(name))
    }

    #[test]
    fn names_match_in_any_common_spelling() {
        for (name, expected) in [
            ("氏名", ColumnCategory::PersonName),
            ("ﾌﾘｶﾞﾅ", ColumnCategory::PersonName),
            ("First Name", ColumnCategory::PersonName),
            (" 住 所 ", ColumnCategory::Address),
            ("Ｅ－ｍａｉｌ", ColumnCategory::Email),
            ("TEL", ColumnCategory::Phone),
            ("電話\n番号", ColumnCategory::Phone),
            ("Emp_No", ColumnCategory::EmployeeId),
            ("顧客ＩＤ", ColumnCategory::CustomerId),
            ("診断名", ColumnCategory::Health),
            ("annual-income", ColumnCategory::Financial),
            ("PASSWORD", ColumnCategory::Credential),
            ("取引先", ColumnCategory::CustomerName),
            ("契約金額", ColumnCategory::ContractAmount),
            ("備考", ColumnCategory::FreeText),
        ] {
            assert_eq!(category(name), Some(expected), "{name}");
        }
        for name in [
            "",
            " ",
            "担当",
            "金額",
            "name",
            "address",
            "氏名と住所",
            "ログインPW",
        ] {
            assert_eq!(category(name), None, "{name}");
        }
    }

    #[test]
    fn dictionary_names_are_normalized_and_unique() {
        let mut seen = std::collections::HashSet::new();
        for (_, names) in DICTIONARY {
            for name in *names {
                assert_eq!(normalize_name(name), *name);
                assert!(seen.insert(*name), "{name}");
            }
        }
        for (names, expected) in [
            (EMAIL_NAMES, ColumnCategory::Email),
            (PHONE_NAMES, ColumnCategory::Phone),
        ] {
            for name in names {
                assert_eq!(category(name), Some(expected), "{name}");
            }
        }
    }

    #[test]
    fn ids_round_trip() {
        for category in ColumnCategory::ALL {
            assert_eq!(ColumnCategory::from_id(category.id()), Some(*category));
            let json = serde_json::to_value(category).unwrap();
            assert_eq!(json, category.id());
        }
        assert_eq!(ColumnCategory::Credential.kind(), "secret");
    }

    #[test]
    fn shape_needs_most_values_to_be_whole_addresses() {
        // not real personal data: synthetic detector fixture values only
        let mail = "user@example.com";
        assert_eq!(by_shape(&[mail; 2]), None);
        assert_eq!(by_shape(&[mail; 3]), Some((ColumnCategory::Email, 1.0)));
        assert_eq!(
            by_shape(&[mail, mail, mail, mail, "-"]),
            Some((ColumnCategory::Email, 0.8))
        );
        assert_eq!(by_shape(&[mail, mail, mail, "-"]), None);
        assert_eq!(by_shape(&["連絡先は user@example.com です"; 5]), None);
        assert_eq!(
            by_shape(&["090-1234-5678", "03-1234-5678", "080-1234-5678"]),
            Some((ColumnCategory::Phone, 1.0))
        );
        assert_eq!(by_shape(&["2026-01-02", "1,200,000", "123"]), None);
    }
}
