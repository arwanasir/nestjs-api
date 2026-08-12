import { Controller, Get, Req, UseGuards } from "@nestjs/common";
import { User } from "generated/prisma/browser";
import { GetUser } from "src/auth/decorator";
import { JwtGuard } from "src/auth/guard";
;



@Controller('user')
export class UserController {
    @UseGuards(JwtGuard)
    @Get('me')
    GetMe(@GetUser() user: User) {
        return user;
    }
}