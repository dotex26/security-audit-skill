@Controller('c')
export class C {
  @Get('open')
  a() {}
  @UseGuards(JwtGuard)
  @Post('safe')
  b() {}
}
