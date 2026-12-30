class C {
  [HttpGet("open")]
  public X A(string n) => db.Items.FromSqlRaw($"SELECT * FROM t WHERE n = '{n}'");
  [Authorize]
  [HttpPost("safe")]
  public X B(string n) => db.Items.FromSqlInterpolated($"SELECT * FROM t WHERE n = {n}");
}
