use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    if !tx.schema().has_table("verifications").await? {
        tx.schema()
            .create("verifications", |table| {
                table.string("id").primary();
                table.string("identifier").index();
                table.text("value");
                table.timestamp("expiresAt");
                table.timestamp("createdAt").use_current();
                table.timestamp("updatedAt");
            })
            .await?;
    }

    if !tx.schema().has_table("rate_limit").await? {
        tx.schema()
            .create("rate_limit", |table| {
                table.string("id").primary();
                table.string("key").unique();
                table.integer("count");
                table.big_integer("lastRequest");
            })
            .await?;
    }

    Ok(())
}
