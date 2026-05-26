use super::{SinkCategory, SinkPattern, Severity, TaintedArgSpec};

pub fn patterns() -> Vec<SinkPattern> {
    vec![
        // Execute* variants trigger when any arg is tainted OR the receiver's
        // CommandText was set to a tainted value (tracked via receiver_tainted).
        SinkPattern {
            receiver_type: Some("SqlCommand"),
            method_name: "ExecuteNonQuery",
            tainted_arg: TaintedArgSpec::Any,
            category: SinkCategory::SqlInjection,
            severity: Severity::High,
            description: "Tainted SQL string passed to SqlCommand.ExecuteNonQuery()",
        },
        SinkPattern {
            receiver_type: Some("SqlCommand"),
            method_name: "ExecuteReader",
            tainted_arg: TaintedArgSpec::Any,
            category: SinkCategory::SqlInjection,
            severity: Severity::High,
            description: "Tainted SQL string passed to SqlCommand.ExecuteReader()",
        },
        SinkPattern {
            receiver_type: Some("SqlCommand"),
            method_name: "ExecuteScalar",
            tainted_arg: TaintedArgSpec::Any,
            category: SinkCategory::SqlInjection,
            severity: Severity::High,
            description: "Tainted SQL string passed to SqlCommand.ExecuteScalar()",
        },
        // SqlCommand construction with tainted string as first arg
        SinkPattern {
            receiver_type: Some("SqlCommand"),
            method_name: "new",
            tainted_arg: TaintedArgSpec::Position(0),
            category: SinkCategory::SqlInjection,
            severity: Severity::High,
            description: "Tainted string passed to SqlCommand constructor",
        },
        // SqlDataAdapter construction
        SinkPattern {
            receiver_type: Some("SqlDataAdapter"),
            method_name: "new",
            tainted_arg: TaintedArgSpec::Position(0),
            category: SinkCategory::SqlInjection,
            severity: Severity::High,
            description: "Tainted string passed to SqlDataAdapter constructor",
        },
        // Entity Framework / raw SQL
        SinkPattern {
            receiver_type: None,
            method_name: "SqlQuery",
            tainted_arg: TaintedArgSpec::Any,
            category: SinkCategory::SqlInjection,
            severity: Severity::High,
            description: "Tainted string passed to Database.SqlQuery()",
        },
        SinkPattern {
            receiver_type: None,
            method_name: "ExecuteSqlCommand",
            tainted_arg: TaintedArgSpec::Any,
            category: SinkCategory::SqlInjection,
            severity: Severity::High,
            description: "Tainted string passed to Database.ExecuteSqlCommand()",
        },
        SinkPattern {
            receiver_type: None,
            method_name: "FromSqlRaw",
            tainted_arg: TaintedArgSpec::Position(0),
            category: SinkCategory::SqlInjection,
            severity: Severity::High,
            description: "Tainted string passed to EF Core FromSqlRaw()",
        },
        // Dapper
        SinkPattern {
            receiver_type: None,
            method_name: "Query",
            tainted_arg: TaintedArgSpec::Position(0),
            category: SinkCategory::SqlInjection,
            severity: Severity::Medium,
            description: "Tainted string passed to Dapper Query() — verify parameterization",
        },
        SinkPattern {
            receiver_type: None,
            method_name: "Execute",
            tainted_arg: TaintedArgSpec::Position(0),
            category: SinkCategory::SqlInjection,
            severity: Severity::Medium,
            description: "Tainted string passed to Dapper Execute() — verify parameterization",
        },
    ]
}
