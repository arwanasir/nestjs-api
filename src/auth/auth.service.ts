import { ForbiddenException, Injectable } from "@nestjs/common";
import { PrismaService } from "src/prisma/prisma.service";
import { AuthDto } from "./dto";
import * as argon from 'argon2';
import { PrismaClientKnownRequestError } from "@prisma/client/runtime/client";
import { ConfigService } from "@nestjs/config";
import { JwtModule, JwtService } from "@nestjs/jwt";
@Injectable({})
export class AuthService {
    constructor(private prisma: PrismaService, private config: ConfigService, private jwt: JwtService) {

    }
    async signup(dto: AuthDto) {
        try {
            const hash = await argon.hash(dto.password)
            const user = await this.prisma.create({
                data: {
                    email: dto.email,
                    hash
                }
            })
            return this.signToken(user.id, user.email)

        }
        catch (error) {
            if (error instanceof PrismaClientKnownRequestError) {
                if (error.code === 'P2002') {
                    throw new ForbiddenException('credentials taken')

                }
            }
            throw error;
        }

    }

    async signin(dto: AuthDto) {

        const user = await this.prisma.findUnique({
            where: {
                email: dto.email
            }
        })
        if (!user) throw new ForbiddenException("credential incorrect ");
        const hash = user.hash
        const ispassword = await argon.verify(hash, dto.password);
        if (!ispassword) throw new ForbiddenException("credentials incorrect ");

        return this.signToken(user.id, user.email)
    }

    signToken(userid: number, email: string): Promise<{ access_token: string }> {
        const payload = {
            sub: userid,
            email
        }
        const secret = this.config.get("JWT_SECRET");
        const token = this.jwt.signAsync(payload, {
            expiresIn: '15m',
            secret
        })

        return {
            access_token: token,
        }
    }
}