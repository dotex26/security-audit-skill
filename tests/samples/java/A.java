@RestController
class A {
  @GetMapping("/open") String a(String n){ return jdbc.query("SELECT * FROM t WHERE n = '" + n + "'"); }
  @PreAuthorize("hasRole('ADMIN')")
  @DeleteMapping("/x/{id}") void d(Long id){ repo.deleteById(id); }
}
