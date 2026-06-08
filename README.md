// backend/src/routes/auth.router.ts
import express, { Request, Response } from 'express';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { PrismaClient, UserRole } from '@prisma/client';
import { sendVerificationEmail } from '../services/email.service';
import { createValidationMiddleware } from '../middleware/validate';
import { registerSchema } from '../validators/auth.validator';
import crypto from 'crypto';

const router = express.Router();
const prisma = new PrismaClient();

// Helper: generate tokens
function generateTokens(userId: string, role: UserRole) {
  const accessToken = jwt.sign(
    { userId, role },
    process.env.JWT_SECRET!,
    { expiresIn: '15m' }
  );
  const refreshToken = jwt.sign(
    { userId },
    process.env.JWT_REFRESH_SECRET!,
    { expiresIn: '30d' }
  );
  return { accessToken, refreshToken };
}

// ────────────────────────────────────────────────
// POST /api/v1/auth/register
// Handles both BRAND and CREATOR registration
// ────────────────────────────────────────────────
router.post('/register', createValidationMiddleware(registerSchema), async (req: Request, res: Response) => {
  try {
    const { email, password, role, phone, profileData } = req.body;

    // Check duplicate email
    const existing = await prisma.user.findUnique({ where: { email } });
    if (existing) {
      return res.status(409).json({
        success: false,
        message: 'Пользователь с таким email уже зарегистрирован',
        code: 'EMAIL_TAKEN',
      });
    }

    const passwordHash = await bcrypt.hash(password, 12);
    const emailVerifyToken = crypto.randomBytes(32).toString('hex');
    const emailVerifyExpiry = new Date(Date.now() + 24 * 60 * 60 * 1000); // 24h

    // Create user + profile in a single transaction
    const user = await prisma.$transaction(async (tx) => {
      const newUser = await tx.user.create({
        data: {
          email,
          phone: phone || null,
          passwordHash,
          role: role.toUpperCase() as UserRole,
          emailVerifyToken,
          emailVerifyExpiry,
        },
      });

      if (role.toUpperCase() === 'BRAND') {
        await tx.brandProfile.create({
          data: {
            userId: newUser.id,
            companyName: profileData.companyName,
            inn: profileData.inn || null,
            industry: profileData.industry,
            website: profileData.website || null,
          },
        });
      }

      if (role.toUpperCase() === 'CREATOR') {
        await tx.creatorProfile.create({
          data: {
            userId: newUser.id,
            displayName: profileData.displayName,
            categories: profileData.categories || [],
            contentTypes: profileData.contentTypes || [],
            city: profileData.city || null,
            // Social platform links
            vkUrl: profileData.vkUrl || null,
            vkFollowers: profileData.vkFollowers || null,
            youtubeUrl: profileData.youtubeUrl || null,
            youtubeSubscribers: profileData.youtubeSubscribers || null,
            tiktokUrl: profileData.tiktokUrl || null,
            tiktokFollowers: profileData.tiktokFollowers || null,
            telegramUrl: profileData.telegramUrl || null,
            telegramSubscribers: profileData.telegramSubscribers || null,
          },
        });
      }

      return newUser;
    });

    // Queue verification email (via BullMQ)
    await sendVerificationEmail(email, emailVerifyToken, role);

    const { accessToken, refreshToken } = generateTokens(user.id, user.role);

    // Set refresh token as httpOnly cookie
    res.cookie('refreshToken', refreshToken, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'strict',
      maxAge: 30 * 24 * 60 * 60 * 1000, // 30 days
    });

    return res.status(201).json({
      success: true,
      message: 'Регистрация успешна! Проверьте email для подтверждения.',
      data: {
        userId: user.id,
        email: user.email,
        role: user.role,
        accessToken,
      },
    });

  } catch (error) {
    console.error('[REGISTER ERROR]', error);
    return res.status(500).json({
      success: false,
      message: 'Внутренняя ошибка сервера. Попробуйте позже.',
    });
  }
});

// ────────────────────────────────────────────────
// GET /api/v1/auth/verify-email/:token
// ────────────────────────────────────────────────
router.get('/verify-email/:token', async (req: Request, res: Response) => {
  const { token } = req.params;

  const user = await prisma.user.findFirst({
    where: {
      emailVerifyToken: token,
      emailVerifyExpiry: { gt: new Date() },
    },
  });

  if (!user) {
    return res.status(400).json({
      success: false,
      message: 'Ссылка недействительна или истекла. Запросите новую.',
    });
  }

  await prisma.user.update({
    where: { id: user.id },
    data: {
      isEmailVerified: true,
      emailVerifyToken: null,
      emailVerifyExpiry: null,
    },
  });

  // Redirect to frontend with success param
  return res.redirect(`${process.env.FRONTEND_URL}/login?verified=true`);
});

// ────────────────────────────────────────────────
// POST /api/v1/auth/telegram
// Telegram Login Widget verification
// ────────────────────────────────────────────────
router.post('/telegram', async (req: Request, res: Response) => {
  const { id, first_name, username, hash, auth_date, role } = req.body;

  // Verify Telegram hash
  const botToken = process.env.TELEGRAM_BOT_TOKEN!;
  const secretKey = crypto.createHash('sha256').update(botToken).digest();
  const dataCheckString = Object.entries({ id, first_name, username, auth_date })
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}=${v}`)
    .join('\n');

  const expectedHash = crypto
    .createHmac('sha256', secretKey)
    .update(dataCheckString)
    .digest('hex');

  if (expectedHash !== hash) {
    return res.status(401).json({ success: false, message: 'Невалидная подпись Telegram' });
  }

  // Auth date must be within 1 hour
  if (Date.now() / 1000 - Number(auth_date) > 3600) {
    return res.status(401).json({ success: false, message: 'Данные авторизации устарели' });
  }

  // Find or create user
  let user = await prisma.user.findUnique({ where: { telegramId: String(id) } });

  if (!user) {
    user = await prisma.user.create({
      data: {
        telegramId: String(id),
        telegramUsername: username,
        email: `tg_${id}@klipmarket.ru`, // placeholder, user updates later
        role: (role?.toUpperCase() || 'CREATOR') as UserRole,
        isEmailVerified: true, // Telegram auth = trusted
      },
    });
    // Create stub profile
    if (user.role === 'CREATOR') {
      await prisma.creatorProfile.create({
        data: {
          userId: user.id,
          displayName: first_name,
          categories: [],
          contentTypes: [],
          portfolioUrls: [],
        },
      });
    }
  }

  const { accessToken, refreshToken } = generateTokens(user.id, user.role);

  res.cookie('refreshToken', refreshToken, {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict',
    maxAge: 30 * 24 * 60 * 60 * 1000,
  });

  return res.json({
    success: true,
    data: { userId: user.id, role: user.role, accessToken },
  });
});

export default router;

// frontend/app/briefs/page.tsx
'use client';

import { useState, useEffect } from 'react';
import { useRouter } from 'next/navigation';
import { useQuery } from '@tanstack/react-query';

// ── Types ───────────────────────────────────────────────────────
interface Brief {
  id: string;
  title: string;
  description: string;
  budget: number;
  currency: string;
  deadline: string;
  category: string;
  platforms: string[];
  isPromoted: boolean;
  proposalCount: number;
  brand: {
    companyName: string;
    logoUrl: string | null;
    isVerified: boolean;
  };
}

interface FilterState {
  category: string;
  platform: string;
  minBudget: string;
  maxBudget: string;
}

// ── Constants ────────────────────────────────────────────────────
const CATEGORIES = ['Все', 'Технологии', 'Лайфстайл', 'Игры', 'Мода', 'Еда', 'Спорт', 'Бьюти'];
const PLATFORMS  = ['Все', 'VK', 'YouTube', 'TikTok', 'Telegram', 'RuTube'];

// ── API Fetch ────────────────────────────────────────────────────
async function fetchBriefs(filters: FilterState): Promise<Brief[]> {
  const params = new URLSearchParams();
  if (filters.category !== 'Все') params.set('category', filters.category.toLowerCase());
  if (filters.platform !== 'Все') params.set('platform', filters.platform.toLowerCase());
  if (filters.minBudget) params.set('minBudget', filters.minBudget);
  if (filters.maxBudget) params.set('maxBudget', filters.maxBudget);

  const res = await fetch(`/api/v1/briefs?${params.toString()}`);
  if (!res.ok) throw new Error('Ошибка загрузки брифов');
  const data = await res.json();
  return data.data;
}

// ── Main Page ────────────────────────────────────────────────────
export default function BriefsPage() {
  const [filters, setFilters] = useState<FilterState>({
    category: 'Все',
    platform: 'Все',
    minBudget: '',
    maxBudget: '',
  });

  const { data: briefs, isLoading, isError } = useQuery({
    queryKey: ['briefs', filters],
    queryFn: () => fetchBriefs(filters),
    staleTime: 30_000,
  });

  return (
    <div className="min-h-screen bg-gray-50">
      {/* Page header */}
      <div className="bg-white border-b sticky top-0 z-10">
        <div className="max-w-7xl mx-auto px-4 py-4 flex items-center justify-between">
          <div>
            <h1 className="text-2xl font-bold text-gray-900">Доступные бриефы</h1>
            <p className="text-sm text-gray-500">
              Найдите проекты, подходящие вашей аудитории
            </p>
          </div>
          <span className="text-sm text-gray-500">
            {briefs?.length ?? 0} брифов доступно
          </span>
        </div>
      </div>

      <div className="max-w-7xl mx-auto px-4 py-6 flex gap-6">
        {/* ── Sidebar Filters ───────────────────────────────── */}
        <aside className="hidden md:block w-64 shrink-0">
          <div className="bg-white rounded-xl shadow-sm p-5 sticky top-24">
            <h2 className="font-semibold text-gray-800 mb-4">Фильтры</h2>

            {/* Category */}
            <div className="mb-5">
              <p className="text-xs font-medium text-gray-500 uppercase tracking-wide mb-2">
                Категория
              </p>
              <div className="space-y-1">
                {CATEGORIES.map((cat) => (
                  <button
                    key={cat}
                    onClick={() => setFilters((f) => ({ ...f, category: cat }))}
                    className={`w-full text-left px-3 py-2 rounded-lg text-sm transition-colors ${
                      filters.category === cat
                        ? 'bg-blue-50 text-blue-700 font-medium'
                        : 'text-gray-600 hover:bg-gray-50'
                    }`}
                  >
                    {cat}
                  </button>
                ))}
              </div>
            </div>

            {/* Platform */}
            <div className="mb-5">
              <p className="text-xs font-medium text-gray-500 uppercase tracking-wide mb-2">
                Платформа
              </p>
              <div className="space-y-1">
                {PLATFORMS.map((p) => (
                  <button
                    key={p}
                    onClick={() => setFilters((f) => ({ ...f, platform: p }))}
                    className={`w-full text-left px-3 py-2 rounded-lg text-sm transition-colors ${
                      filters.platform === p
                        ? 'bg-blue-50 text-blue-700 font-medium'
                        : 'text-gray-600 hover:bg-gray-50'
                    }`}
                  >
                    {p}
                  </button>
                ))}
              </div>
            </div>

            {/* Budget Range */}
            <div>
              <p className="text-xs font-medium text-gray-500 uppercase tracking-wide mb-2">
                Бюджет (₽)
              </p>
              <div className="flex gap-2">
                <input
                  type="number"
                  placeholder="От"
                  value={filters.minBudget}
                  onChange={(e) => setFilters((f) => ({ ...f, minBudget: e.target.value }))}
                  className="w-full border rounded-lg px-2 py-1.5 text-sm"
                />
                <input
                  type="number"
                  placeholder="До"
                  value={filters.maxBudget}
                  onChange={(e) => setFilters((f) => ({ ...f, maxBudget: e.target.value }))}
                  className="w-full border rounded-lg px-2 py-1.5 text-sm"
                />
              </div>
            </div>
          </div>
        </aside>

        {/* ── Brief Cards Grid ──────────────────────────────── */}
        <main className="flex-1 min-w-0">
          {isLoading && (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              {Array.from({ length: 6 }).map((_, i) => (
                <div key={i} className="bg-white rounded-xl h-56 animate-pulse" />
              ))}
            </div>
          )}

          {isError && (
            <p className="text-center text-red-500 py-12">
              Ошибка загрузки брифов. Попробуйте обновить страницу.
            </p>
          )}

          {briefs && briefs.length === 0 && (
            <p className="text-center text-gray-500 py-12">
              Нет брифов по выбранным фильтрам.
            </p>
          )}

          {briefs && briefs.length > 0 && (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              {briefs.map((brief) => (
                <BriefCard key={brief.id} brief={brief} />
              ))}
            </div>
          )}
        </main>
      </div>
    </div>
  );
}

// ── Brief Card Component ─────────────────────────────────────────
function BriefCard({ brief }: { brief: Brief }) {
  const router = useRouter();

  const formatBudget = (amount: number) =>
    amount.toLocaleString('ru-RU') + ' ₽';

  const formatDeadline = (date: string) =>
    new Date(date).toLocaleDateString('ru-RU', {
      day: 'numeric',
      month: 'long',
    });

  const platformIcons: Record<string, string> = {
    vk: '🔵',
    youtube: '🔴',
    tiktok: '⚫',
    telegram: '✈️',
    rutube: '🟠',
  };

  return (
    <article
      className={`bg-white rounded-xl shadow-sm hover:shadow-md transition-all cursor-pointer overflow-hidden border ${
        brief.isPromoted ? 'border-blue-400 ring-1 ring-blue-400' : 'border-gray-100'
      }`}
      onClick={() => router.push(`/briefs/${brief.id}`)}
    >
      {/* Promoted badge */}
      {brief.isPromoted && (
        <div className="bg-blue-500 text-white text-xs font-medium px-4 py-1.5">
          ⭐ Продвигаемый бриф
        </div>
      )}

      <div className="p-5">
        {/* Brand info */}
        <div className="flex items-center gap-3 mb-4">
          <div className="w-10 h-10 rounded-full bg-gray-100 flex items-center justify-center shrink-0 text-lg font-bold text-gray-500">
            {brief.brand.logoUrl ? (
              <img
                src={brief.brand.logoUrl}
                alt={brief.brand.companyName}
                className="w-10 h-10 rounded-full object-cover"
              />
            ) : (
              brief.brand.companyName[0].toUpperCase()
            )}
          </div>
          <div className="min-w-0">
            <p className="text-sm font-medium text-gray-900 truncate">
              {brief.brand.companyName}
              {brief.brand.isVerified && (
                <span className="ml-1 text-blue-500" title="Верифицированный бренд">
                  ✓
                </span>
              )}
            </p>
            <p className="text-xs text-gray-400">{brief.category}</p>
          </div>
        </div>

        {/* Brief title & description */}
        <h3 className="font-semibold text-gray-900 mb-1 line-clamp-2 leading-tight">
          {brief.title}
        </h3>
        <p className="text-sm text-gray-500 mb-3 line-clamp-2">{brief.description}</p>

        {/* Platforms */}
        <div className="flex flex-wrap gap-1.5 mb-4">
          {brief.platforms.map((p) => (
            <span
              key={p}
              className="bg-gray-100 text-gray-600 text-xs px-2 py-1 rounded-full"
            >
              {platformIcons[p] || ''} {p.toUpperCase()}
            </span>
          ))}
        </div>

        {/* Footer: budget + deadline + apply */}
        <div className="flex items-center justify-between">
          <div>
            <p className="text-lg font-bold text-green-600">{formatBudget(brief.budget)}</p>
            <p className="text-xs text-gray-400">до {formatDeadline(brief.deadline)}</p>
          </div>
          <button
            className="bg-blue-600 text-white text-sm font-medium px-4 py-2 rounded-lg hover:bg-blue-700 transition-colors"
            onClick={(e) => {
              e.stopPropagation();
              router.push(`/briefs/${brief.id}#apply`);
            }}
          >
            Откликнуться
          </button>
        </div>

        {/* Proposal counter */}
        <p className="text-xs text-gray-400 mt-2">
          {brief.proposalCount} заявок уже отправлено
        </p>
      </div>
    </article>
  );
}

// backend/src/services/payment.service.ts
import { PrismaClient } from '@prisma/client';
import crypto from 'crypto';

const prisma = new PrismaClient();

const YOOKASSA_SHOP_ID  = process.env.YOOKASSA_SHOP_ID!;
const YOOKASSA_SECRET   = process.env.YOOKASSA_SECRET_KEY!;
const YOOKASSA_BASE_URL = 'https://api.yookassa.ru/v3';

// ── Platform fee rates per subscription tier ─────────────────────
const FEE_RATES: Record<string, number> = {
  FREE:       0.05,  // 5%
  LITE:       0.05,  // 5%
  PRO:        0.05,  // 5%
  ENTERPRISE: 0.03,  // 3% — ENTERPRISE discount
};

// ── YooKassa base request helper ─────────────────────────────────
async function yookassaRequest(
  method: 'GET' | 'POST',
  endpoint: string,
  body?: object,
  idempotenceKey?: string
) {
  const credentials = Buffer.from(`${YOOKASSA_SHOP_ID}:${YOOKASSA_SECRET}`).toString('base64');

  const response = await fetch(`${YOOKASSA_BASE_URL}${endpoint}`, {
    method,
    headers: {
      'Authorization': `Basic ${credentials}`,
      'Content-Type': 'application/json',
      ...(idempotenceKey ? { 'Idempotence-Key': idempotenceKey } : {}),
    },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });

  if (!response.ok) {
    const error = await response.json();
    throw new Error(`YooKassa API error: ${JSON.stringify(error)}`);
  }

  return response.json();
}

// ── STEP 1: Create escrow payment (funds held, not captured) ─────
export async function createEscrowPayment(campaignId: string, brandUserId: string) {
  // Load campaign with brand subscription info
  const campaign = await prisma.campaign.findUnique({
    where: { id: campaignId },
    include: {
      brief: {
        include: {
          brand: { include: { user: true } },
        },
      },
    },
  });

  if (!campaign) throw new Error('Кампания не найдена');
  if (campaign.escrowStatus === 'held') throw new Error('Эскроу уже создан');

  const brand = campaign.brief.brand;
  const feeRate = FEE_RATES[brand.subscription] || 0.05;
  const totalAmount = Number(campaign.agreedAmount);
  const platformFee = parseFloat((totalAmount * feeRate).toFixed(2));
  const creatorPayout = parseFloat((totalAmount - platformFee).toFixed(2));

  const idempotenceKey = `escrow-create-${campaignId}`;

  // Create payment with capture=false (authorization hold — simulates escrow)
  const payment = await yookassaRequest('POST', '/payments', {
    amount: {
      value: totalAmount.toFixed(2),
      currency: 'RUB',
    },
    capture: false, // Funds held but not captured — this is our escrow mechanism
    confirmation: {
      type: 'redirect',
      return_url: `${process.env.FRONTEND_URL}/campaigns/${campaignId}?payment=success`,
    },
    description: `Эскроу: кампания #${campaignId.slice(0, 8)} — ${campaign.brief.title}`,
    metadata: {
      campaignId,
      platformFee: platformFee.toFixed(2),
      creatorPayout: creatorPayout.toFixed(2),
      feeRate: feeRate.toString(),
    },
    receipt: {
      customer: { email: brand.user.email },
      items: [{
        description: campaign.brief.title.slice(0, 128),
        quantity: '1.00',
        amount: { value: totalAmount.toFixed(2), currency: 'RUB' },
        vat_code: 1,
        payment_mode: 'full_prepayment',
        payment_subject: 'service',
      }],
    },
  }, idempotenceKey);

  // Persist escrow info and updated fee calculations
  await prisma.$transaction([
    prisma.campaign.update({
      where: { id: campaignId },
      data: {
        escrowPaymentId: payment.id,
        escrowStatus: 'pending',
        platformFeeRate: feeRate,
        platformFee,
        creatorPayout,
      },
    }),
    prisma.transaction.create({
      data: {
        campaignId,
        userId: brandUserId,
        type: 'ESCROW_DEPOSIT',
        amount: totalAmount,
        platformFee,
        netAmount: creatorPayout,
        currency: 'RUB',
        status: 'PENDING',
        yookassaPaymentId: payment.id,
        description: `Эскроу для кампании ${campaignId}`,
        metadata: payment,
      },
    }),
  ]);

  return {
    paymentId: payment.id,
    confirmationUrl: payment.confirmation.confirmation_url,
    amount: totalAmount,
    platformFee,
    creatorPayout,
  };
}

// ── STEP 2: Capture payment once campaign is completed ───────────
export async function releaseEscrow(campaignId: string) {
  const campaign = await prisma.campaign.findUnique({
    where: { id: campaignId },
    include: {
      proposal: { include: { creator: { include: { user: true } } } },
    },
  });

  if (!campaign) throw new Error('Кампания не найдена');
  if (campaign.escrowStatus !== 'held') throw new Error('Эскроу не активен');
  if (!campaign.escrowPaymentId) throw new Error('Payment ID отсутствует');

  const idempotenceKey = `escrow-capture-${campaignId}`;

  // Capture the held payment (charges the brand's card)
  const capture = await yookassaRequest(
    'POST',
    `/payments/${campaign.escrowPaymentId}/capture`,
    {
      amount: {
        value: Number(campaign.agreedAmount).toFixed(2),
        currency: 'RUB',
      },
    },
    idempotenceKey
  );

  // Update campaign and record payout transaction
  await prisma.$transaction([
    prisma.campaign.update({
      where: { id: campaignId },
      data: {
        escrowStatus: 'released',
        status: 'COMPLETED',
        completedAt: new Date(),
      },
    }),
    prisma.transaction.create({
      data: {
        campaignId,
        userId: campaign.proposal.creator.userId,
        type: 'CREATOR_PAYOUT',
        amount: Number(campaign.creatorPayout),
        platformFee: 0,
        netAmount: Number(campaign.creatorPayout),
        currency: 'RUB',
        status: 'COMPLETED',
        description: `Выплата за кампанию ${campaignId}`,
      },
    }),
    // Update creator stats
    prisma.creatorProfile.update({
      where: { id: campaign.proposal.creatorId },
      data: {
        completedCampaigns: { increment: 1 },
        totalEarnings: { increment: Number(campaign.creatorPayout) },
      },
    }),
  ]);

  return capture;
}

// ── STEP 3: Refund escrow (dispute resolved in brand's favor) ────
export async function refundEscrow(campaignId: string) {
  const campaign = await prisma.campaign.findUnique({ where: { id: campaignId } });

  if (!campaign?.escrowPaymentId) throw new Error('Эскроу не найден');

  const idempotenceKey = `escrow-refund-${campaignId}`;

  const refund = await yookassaRequest('POST', '/refunds', {
    payment_id: campaign.escrowPaymentId,
    amount: {
      value: Number(campaign.agreedAmount).toFixed(2),
      currency: 'RUB',
    },
    description: `Возврат по кампании ${campaignId} — решение администратора`,
  }, idempotenceKey);

  await prisma.campaign.update({
    where: { id: campaignId },
    data: { escrowStatus: 'refunded', status: 'CANCELLED' },
  });

  return refund;
}

// ── STEP 4: Webhook handler (called by YooKassa on payment events) ─
export async function handleYookassaWebhook(rawBody: string, signature: string) {
  // Verify webhook authenticity
  const expectedSig = crypto
    .createHmac('sha256', YOOKASSA_SECRET)
    .update(rawBody)
    .digest('hex');

  if (expectedSig !== signature) {
    throw new Error('Невалидная подпись вебхука YooKassa');
  }

  const event = JSON.parse(rawBody);
  const { type, object } = event;

  if (type === 'payment.succeeded') {
    // Payment captured — update transaction status
    await prisma.transaction.updateMany({
      where: { yookassaPaymentId: object.id },
      data: { status: 'COMPLETED', yookassaStatus: 'succeeded' },
    });

    // If this was an escrow, mark as "held"
    await prisma.campaign.updateMany({
      where: { escrowPaymentId: object.id },
      data: { escrowStatus: object.captured ? 'released' : 'held' },
    });
  }

  if (type === 'payment.canceled') {
    await prisma.transaction.updateMany({
      where: { yookassaPaymentId: object.id },
      data: { status: 'FAILED', yookassaStatus: 'canceled' },
    });
  }

  if (type === 'refund.succeeded') {
    await prisma.transaction.create({
      data: {
        userId: 'system',
        type: 'REFUND',
        amount: Number(object.amount.value),
        platformFee: 0,
        netAmount: Number(object.amount.value),
        currency: 'RUB',
        status: 'COMPLETED',
        description: `Возврат по платежу ${object.payment_id}`,
      },
    });
  }
}


# ── Stage 1: Builder ──────────────────────────────────────────────
FROM node:20-alpine AS builder
WORKDIR /app

COPY package*.json ./
RUN npm ci

COPY . .
RUN npx prisma generate
RUN npm run build

# ── Stage 2: Production runner ────────────────────────────────────
FROM node:20-alpine AS runner
WORKDIR /app

ENV NODE_ENV=production

RUN addgroup --system --gid 1001 nodejs
RUN adduser  --system --uid 1001 expressapp

COPY --from=builder /app/dist           ./dist
COPY --from=builder /app/node_modules   ./node_modules
COPY --from=builder /app/package.json   ./package.json
COPY --from=builder /app/prisma         ./prisma

RUN chown -R expressapp:nodejs /app
USER expressapp

EXPOSE 4000

CMD ["node", "dist/server.js"]

version: '3.9'

services:
  # ── PostgreSQL Database ──────────────────────────────────────────
  postgres:
    image: postgres:16-alpine
    container_name: klipmarket_db
    environment:
      POSTGRES_USER:     ${DB_USER:-klipmarket}
      POSTGRES_PASSWORD: ${DB_PASSWORD:-securepassword}
      POSTGRES_DB:       ${DB_NAME:-klipmarket_db}
      POSTGRES_INITDB_ARGS: "--encoding=UTF8 --locale=ru_RU.UTF-8"
    volumes:
      - postgres_data:/var/lib/postgresql/data
    ports:
      - "5432:5432"
    restart: unless-stopped
    networks: [klipmarket]
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U ${DB_USER:-klipmarket}"]
      interval: 10s
      timeout: 5s
      retries: 5

  # ── Redis (Cache + BullMQ) ───────────────────────────────────────
  redis:
    image: redis:7-alpine
    container_name: klipmarket_redis
    command: redis-server --requirepass ${REDIS_PASSWORD:-redispassword} --maxmemory 512mb
    volumes:
      - redis_data:/data
    ports:
      - "6379:6379"
    restart: unless-stopped
    networks: [klipmarket]

  # ── MinIO (S3-compatible video/image storage) ────────────────────
  minio:
    image: minio/minio:latest
    container_name: klipmarket_storage
    command: server /data --console-address ":9001"
    environment:
      MINIO_ROOT_USER:     ${MINIO_USER:-minioadmin}
      MINIO_ROOT_PASSWORD: ${MINIO_PASSWORD:-minioadminpassword}
    volumes:
      - minio_data:/data
    ports:
      - "9000:9000"   # S3 API
      - "9001:9001"   # MinIO Console
    restart: unless-stopped
    networks: [klipmarket]
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:9000/minio/health/live"]
      interval: 30s
      timeout: 20s
      retries: 3

  # ── Backend API ─────────────────────────────────────────────────
  backend:
    build:
      context: ./backend
      dockerfile: Dockerfile
    container_name: klipmarket_api
    environment:
      NODE_ENV:               production
      PORT:                   4000
      DATABASE_URL:           postgresql://${DB_USER:-klipmarket}:${DB_PASSWORD:-securepassword}@postgres:5432/${DB_NAME:-klipmarket_db}
      REDIS_URL:              redis://:${REDIS_PASSWORD:-redispassword}@redis:6379
      JWT_SECRET:             ${JWT_SECRET}
      JWT_REFRESH_SECRET:     ${JWT_REFRESH_SECRET}
      FRONTEND_URL:           ${FRONTEND_URL:-https://klipmarket.ru}
      YOOKASSA_SHOP_ID:       ${YOOKASSA_SHOP_ID}
      YOOKASSA_SECRET_KEY:    ${YOOKASSA_SECRET_KEY}
      TELEGRAM_BOT_TOKEN:     ${TELEGRAM_BOT_TOKEN}
      MINIO_ENDPOINT:         minio
      MINIO_PORT:             9000
      MINIO_ACCESS_KEY:       ${MINIO_USER:-minioadmin}
      MINIO_SECRET_KEY:       ${MINIO_PASSWORD:-minioadminpassword}
      MINIO_BUCKET_CLIPS:     clips
      MINIO_BUCKET_AVATARS:   avatars
      SMSC_LOGIN:             ${SMSC_LOGIN}
      SMSC_PASSWORD:          ${SMSC_PASSWORD}
      UNISENDER_API_KEY:      ${UNISENDER_API_KEY}
    ports:
      - "4000:4000"
    depends_on:
      postgres: { condition: service_healthy }
      redis:    { condition: service_started }
      minio:    { condition: service_healthy }
    restart: unless-stopped
    networks: [klipmarket]

  # ── Frontend (Next.js) ──────────────────────────────────────────
  frontend:
    build:
      context: ./frontend
      dockerfile: Dockerfile
    container_name: klipmarket_web
    environment:
      NEXT_PUBLIC_API_URL:     https://api.klipmarket.ru
      NEXT_PUBLIC_WS_URL:      wss://api.klipmarket.ru
      NEXT_PUBLIC_TELEGRAM_BOT: ${TELEGRAM_BOT_NAME}
    ports:
      - "3000:3000"
    depends_on:
      - backend
    restart: unless-stopped
    networks: [klipmarket]

  # ── Nginx Reverse Proxy ─────────────────────────────────────────
  nginx:
    image: nginx:alpine
    container_name: klipmarket_nginx
    ports:
      - "80:80"
      - "443:443"
    volumes:
      - ./nginx/nginx.conf:/etc/nginx/nginx.conf:ro
      - ./nginx/ssl:/etc/nginx/ssl:ro
      - certbot_data:/var/www/certbot:ro
    depends_on:
      - frontend
      - backend
    restart: unless-stopped
    networks: [klipmarket]

volumes:
  postgres_data:
  redis_data:
  minio_data:
  certbot_data:

networks:
  klipmarket:
    driver: bridge

events { worker_connections 1024; }

http {
  # Large uploads for 4K video
  client_max_body_size 2G;
  client_body_timeout  300s;
  proxy_read_timeout   300s;

  # Gzip for Cyrillic content
  gzip on;
  gzip_types text/plain text/css application/json application/javascript;

  server {
    listen 80;
    server_name klipmarket.ru www.klipmarket.ru;
    return 301 https://$host$request_uri;
  }

  server {
    listen 443 ssl http2;
    server_name klipmarket.ru www.klipmarket.ru;

    ssl_certificate     /etc/nginx/ssl/fullchain.pem;
    ssl_certificate_key /etc/nginx/ssl/privkey.pem;

    # Frontend
    location / {
      proxy_pass http://frontend:3000;
      proxy_set_header Host $host;
      proxy_set_header X-Real-IP $remote_addr;
    }

    # API
    location /api/ {
      proxy_pass http://backend:4000;
      proxy_set_header Host $host;
      proxy_set_header X-Real-IP $remote_addr;
    }

    # WebSocket (Socket.io for chat)
    location /socket.io/ {
      proxy_pass http://backend:4000;
      proxy_http_version 1.1;
      proxy_set_header Upgrade $http_upgrade;
      proxy_set_header Connection "upgrade";
    }

    # Yandex verification
    location /yandex_verification.html { return 200 'ok'; }
  }
}

# 1. Initial server setup
ssh root@YOUR_SERVER_IP
apt update && apt upgrade -y
apt install -y docker.io docker-compose-v2 nginx certbot ufw fail2ban

# 2. Firewall
ufw allow ssh
ufw allow 80
ufw allow 443
ufw enable

# 3. Clone repo and configure .env
git clone https://github.com/your-org/klipmarket.git /opt/klipmarket
cd /opt/klipmarket
cp .env.example .env
nano .env   # fill in all secrets

# 4. SSL Certificate
certbot certonly --standalone -d klipmarket.ru -d www.klipmarket.ru

# 5. Run Prisma migrations
docker compose run --rm backend npx prisma migrate deploy

# 6. Start all services
docker compose up -d

# 7. Verify all containers
docker compose ps

# .github/workflows/deploy.yml
name: Deploy to Production

on:
  push:
    branches: [main]

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: '20' }
      - run: npm ci && npm test

  deploy:
    needs: test
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Deploy to server via SSH
        uses: appleboy/ssh-action@v1
        with:
          host:     ${{ secrets.SERVER_HOST }}
          username: ${{ secrets.SERVER_USER }}
          key:      ${{ secrets.SERVER_SSH_KEY }}
          script: |
            cd /opt/klipmarket
            git pull origin main
            docker compose build --no-cache backend frontend
            docker compose run --rm backend npx prisma migrate deploy
            docker compose up -d
            docker image prune -f
            echo "✅ Deploy complete: $(date)"


          
