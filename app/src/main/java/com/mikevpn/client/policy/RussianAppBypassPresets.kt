package com.mikevpn.client.policy

/** Category shown as a subtle badge next to Russian apps excluded from VPN automatically. */
enum class RussianAppCategory(val badgeRu: String) {
    BANK("Банк"),
    GOV("Гос"),
    MARKET("Маркет"),
    SERVICE("Сервис"),
}

/**
 * Curated list of popular Russian Android apps (banks, payment systems, government portals,
 * marketplaces, delivery, mobile carriers and local services) that frequently fail, block logins
 * or throttle under foreign VPN IPs.
 *
 * Web browsers (e.g. Yandex Browser, Chrome) and global messengers (e.g. Telegram, WhatsApp) are
 * intentionally NOT auto-excluded so users still get VPN protection inside them by default.
 */
object RussianAppBypassPresets {

    private val neverAutoExclude: Set<String> = setOf(
        "com.yandex.browser",
        "com.yandex.browser.beta",
        "com.yandex.browser.alpha",
        "com.yandex.browser.lite",
        "com.yandex.searchapp",
        "com.android.chrome",
        "org.mozilla.firefox",
        "com.opera.browser",
        "com.microsoft.emmx",
        "org.telegram.messenger",
        "org.telegram.messenger.web",
        "org.thunderdog.challegram",
        "com.whatsapp",
        "com.whatsapp.w4b",
        "com.discord",
        "com.google.android.youtube",
        "com.instagram.android",
        "com.facebook.katana",
        "com.twitter.android",
        "com.zhiliaoapp.musically",
    )

    private val bankPackages: Set<String> = setOf(
        // Сбер
        "ru.sberbankmobile",
        "ru.sberbankmobile_alpha",
        "ru.sberbank.sberbankid",
        "ru.sberbank.sberpay",
        "ru.sberbank.sberkids",
        "ru.sberbank.sbbol",
        "ru.sberbank.spasibo",
        "ru.sberbank.investor",
        "ru.sberdevices.salut",
        "ru.sber.business",
        "ru.sberbank.domclick",
        // Т-Банк (Тинькофф)
        "com.idamob.tinkoff.android",
        "ru.tinkoff.mb.kids",
        "ru.tinkoff.investing",
        "ru.tinkoff.sme",
        "ru.tinkoff.mvno",
        "ru.tinkoff.goabroad",
        "ru.tinkoff.accounting",
        "ru.tbank.android",
        "ru.tbank.investing",
        // ВТБ
        "ru.vtb24.mobilebanking.android",
        "ru.vtb.invest",
        "ru.vtb.mobilebank.business",
        "ru.vtb.lite",
        // Альфа-Банк
        "ru.alfabank.mobile.android",
        "ru.alfabank.oavdo.amc",
        "ru.alfabank.sense",
        "ru.alfadirect.app",
        // Газпромбанк, Совкомбанк, Райффайзен, Ozon Банк, Яндекс Пэй
        "ru.gazprombank.android.mobilebank.app",
        "ru.gazprombank.android.mobilebank.app.gpbi",
        "ru.sovcomcard.halva.v1",
        "ru.sovcombank.investments",
        "ru.raiffeisennews",
        "ru.raiffeisen.rmobile",
        "ru.raiffeisen.rbo",
        "ru.raiffeisen.capital",
        "ru.ozon.fintech.finance",
        "com.yandex.bank",
        "ru.wildberries.bank",
        // Крупные и региональные банки
        "logo.com.mbanking", // ПСБ
        "ru.rshb.dbo", // Россельхозбанк
        "ru.rshb.broker",
        "com.openbank", // Открытие
        "ru.letobank.Prometheus", // Почта Банк
        "ru.mkb.mobile", // МКБ
        "ru.mts.money", // МТС Банк
        "ru.mts.bank",
        "ru.otpbank.mobile", // ОТП Банк
        "ru.uralsib.mobile", // Уралсиб
        "ru.akbars.mobile", // Ак Барс
        "ru.bspb", // Банк Санкт-Петербург
        "ru.rsb.rsbmobile", // Русский Стандарт
        "ru.homecredit.mycredit", // Хоум Банк
        "ru.rencredit.app.mobile", // Ренессанс
        "ru.rosbank.android", // Росбанк
        "ru.unicredit.android", // ЮниКредит
        "ru.skbbank.ib", // Синара
        "com.bank.domrf", // Банк ДОМ.РФ
        "ru.domrf.bank",
        "ru.ffin.bank", // Цифра банк
        "ru.bcs.bcsbank", // БКС
        "ru.bcs.express",
        "ru.finam.finamtrade", // Финам
        "ru.avangard.sbpclient", // Авангард
        "ru.absolutbank.mobile", // Абсолют
        "ru.zenit.mobile", // Зенит
        "ru.ubrr.mobile", // УБРиР
        "ru.centrinvest.mobile", // Центр-инвест
        "ru.novikom.mobile", // Новиком
        "ru.rncb.mobile", // РНКБ
        "ru.genbank.mobile", // Генбанк
        "ru.tochka.bank", // Точка
        "ru.modulbank.app", // Модульбанк
        "ru.ftc.faktura.pskb", // Примсоцбанк
        "ru.ftc.faktura.dvbank", // Дальневосточный банк
        "ru.ftc.faktura.primorye", // Банк Приморье
        "ru.atb.mobile", // АТБ
        "su.atb.mobile",
        "ru.expobank.mobile", // Экспобанк
        "ru.ingos.bank", // Ингосстрах Банк
        "ru.forabank.mobile", // Фора-Банк
        // Платежи и карты
        "ru.nspk.sbpay", // СБПэй
        "ru.nspk.mirpay", // Mir Pay
        "ru.nspk.mir.loyalty", // Привет!
        "ru.yoo.money", // ЮMoney
        "ru.cardsmobile.mw3", // Кошелёк
        "ru.koronapay.app", // Золотая Корона
        "ru.cft.korona",
        "com.tinkoff.dolyame", // Долями
    )

    private val govPackages: Set<String> = setOf(
        // Госуслуги и ФНС
        "ru.rostel", // Госуслуги
        "ru.gosuslugi.pos", // Госуслуги Решаем вместе
        "ru.gosuslugi.auto", // Госуслуги Авто
        "ru.gosuslugi.dom", // Госуслуги Дом
        "ru.gosuslugi.goskey", // Госключ
        "ru.gosuslugi.kultura", // Госуслуги Культура
        "ru.gosuslugi.biometrics", // Госуслуги Биометрия
        "ru.gosuslugi.business",
        "ru.gosuslugi.mvd",
        "ru.gosuslugi.scan",
        "ru.fns.lkfl", // Налоги ФЛ
        "ru.fns.lkip", // Налоги ИП
        "com.gnivc.selfemployed", // Мой налог
        "ru.fns.billchecker", // Проверка чеков ФНС
        "ru.crpt.mark", // Честный ЗНАК
        "ru.fssp.fssp", // ФССП
        "com.octopod.russianpost.client.android", // Почта России
        // Москва, СПб и региональные госсервисы
        "ru.mos.app", // Моя Москва
        "ru.mos.emias", // ЕМИАС
        "ru.emias.patient",
        "ru.mos.school", // МЭШ
        "ru.mes.dnevnik.fgis", // Моя школа
        "ru.dnevnik.mobile", // Дневник.ру
        "ru.mos.parking", // Парковки России
        "ru.mosmetro.metro", // Метро Москвы
        "ru.transport.mos", // Московский транспорт
        "ru.mos.activecitizen", // Активный гражданин
        "ru.spb.iac.ourspb", // Наш Санкт-Петербург
        "ru.tatar.uslugi", // Услуги РТ
        "ru.primorsky.gosuslugi",
        // Транспорт, штрафы, RuStore
        "ru.rzd.pass", // РЖД Пассажирам
        "com.utz.rzd",
        "ru.aeroflot.app", // Аэрофлот
        "ru.s7.android", // S7 Airlines
        "aero.pobeda.app", // Победа
        "ru.uralairlines.app", // Уральские авиалинии
        "ru.utair.app", // Utair
        "ru.aurora.app", // Аврора
        "com.shtrafy.gibdd", // Штрафы ГИБДД
        "ru.bip.android",
        "com.rosfines",
        "ru.avtodor.tr", // Автодор
        "ru.vk.store", // RuStore
        "ru.vk.calls.edu", // Сферум
        "ru.oneme.app", // MAX
    )

    private val marketPackages: Set<String> = setOf(
        // Главные маркетплейсы
        "com.wildberries.ru",
        "ru.wildberries.seller",
        "ru.wildberries.point",
        "ru.ozon.app.android",
        "ru.ozon.seller",
        "ru.ozon.travel",
        "ru.ozon.hire",
        "ru.beru.android", // Яндекс Маркет
        "ru.goods.goods", // Мегамаркет
        "ru.aliexpress.buyer", // AliExpress Россия
        "ru.kazanexpress.app", // Магнит Маркет / KazanExpress
        "ru.magnit.market",
        "com.lamoda.lite", // Lamoda
        "com.joom", // Joom
        "goldapple.ru.goldapple.customers", // Золотое Яблоко
        "ru.letu.app", // ЛЭТУАЛЬ
        "ru.rivegauche.app", // Рив Гош
        // Классифайды, авто, недвижимость, работа
        "com.avito.android", // Авито
        "com.allgoritm.youla", // Юла
        "ru.auto.ara", // Авто.ру
        "ru.farpost.dromfilter", // Дром
        "ru.farpost.dromauto",
        "ru.farpost.android", // FarPost
        "ru.cian.main", // Циан
        "ru.hh.android", // hh.ru
        "ru.superjob.client.android",
        "ru.profi.client", // Профи.ру
        "ru.youdo.android",
        // Электроника, дом, спорт, дети
        "com.dns.shop.android", // DNS
        "ru.dns_shop.android",
        "ru.mvideo.app", // М.Видео
        "ru.eldorado.app", // Эльдорадо
        "ru.citilink.app", // Ситилинк
        "ru.vseinstrumenti.app", // ВсеИнструменты
        "ru.petrovich.app", // Петрович
        "ru.leroymerlin.mobile", // Лемана ПРО
        "ru.hoff.app", // Hoff
        "ru.sportmaster.app", // Спортмастер
        "ru.detmir.app", // Детский мир
        "ru.chitai_gorod.app", // Читай-город
        "ru.sokolov.app", // SOKOLOV
        "ru.sunlight.app", // Sunlight
        "ru.ostin.app", // O'STIN
        "ru.gloriajeans.app",
        "ru.befree.app",
        "ru.kari.app", // kari
        // Продукты и доставка еды
        "ru.instamart", // Купер (СберМаркет)
        "ru.samokat.app", // Самокат
        "ru.web.samokat",
        "ru.foodfox.client", // Яндекс Еда
        "com.yandex.lavka", // Яндекс Лавка
        "com.deliveryclub", // Деливери
        "ru.tander.magnit", // Магнит
        "pyaterochka.app", // Пятёрочка
        "ru.pyaterochka.app.browser",
        "ru.perekrestok.app", // Перекрёсток
        "ru.vprok.app", // Vprok
        "ru.vkusvill", // ВкусВилл
        "com.icemobile.lenta.prod", // Лента
        "ru.dixy.app", // Дикси
        "ru.auchan.app", // Ашан
        "ru.metro.cc", // METRO
        "ru.okey.app", // О'КЕЙ
        "ru.fixprice.app", // Fix Price
        "ru.krasnoeibeloe.app", // Красное&Белое
        "ru.chizhik.app", // Чижик
        "ru.samberi.app", // Самбери
        "ru.dodopizza.app", // Додо Пицца
        "ru.vkusnoitochka.app", // Вкусно — и точка
        "ru.rostics.app", // ROSTIC'S
        "ru.burgerking.app", // Бургер Кинг
        "ru.tanuki.app",
        "ru.sushimaster.app",
        "ru.eda1.app", // Едадил
        // Службы доставки и аптеки
        "com.cdek.app", // СДЭК
        "ru.cdek.cdekapp",
        "ru.boxberry.app", // Boxberry
        "ru.fivepost.app", // 5Post
        "ru.dellin.app", // Деловые Линии
        "ru.pecom.app", // ПЭК
        "ru.apteka", // Аптека.ру
        "ru.eapteka.app", // ЕАПТЕКА
        "ru.planetazdorovo.app", // Планета Здоровья
        "ru.gorzdrav.app", // Горздрав
        "ru.rigla.app", // Ригла
        "ru.aptekaapril.app", // Апрель
        "ru.monastyrev.app", // Монастырёв
        "ru.zdravcity.app", // Здравсити
    )

    private val servicePackages: Set<String> = setOf(
        // Карты, такси, транспорт, путешествия
        "ru.yandex.taxi", // Яндекс Go
        "ru.yandex.yandexmaps", // Яндекс Карты
        "ru.yandex.yandexnavi", // Яндекс Навигатор
        "ru.yandex.metro", // Яндекс Метро
        "ru.yandex.rasp", // Яндекс Электрички
        "ru.yandex.zapravki", // Яндекс Заправки
        "ru.yandex.travel", // Яндекс Путешествия
        "ru.yandex.weatherplugin", // Яндекс Погода
        "com.yandex.mobile.drive", // Яндекс Драйв
        "ru.dublgis.dgismobile", // 2ГИС
        "ru.aviasales", // Авиасейлс
        "ru.tutu.tutu_emp", // Туту
        "ru.ostrovok.android", // Островок
        "ru.sutochno.app", // Суточно.ру
        "com.taxsee.taxsee", // Максим
        "com.whoosh.app", // Whoosh
        "ru.mts.urent", // МТС Юрент
        "app.urentbike.ru",
        "com.delimobil", // Делимобиль
        "ru.youdrive.app", // Ситидрайв
        "ru.belkacar.app", // BelkaCar
        "ru.gazpromneft.azs", // АЗС Газпромнефть
        "com.lukoil.mobile", // АЗС Лукойл
        "ru.rosneft.komandacard", // Роснефть
        // Соцсети, почта, облако, медиа РФ
        "com.vkontakte.android", // ВКонтакте
        "com.vk.im", // VK Мессенджер
        "com.vk.vkvideo", // VK Видео
        "com.vk.clips", // VK Клипы
        "com.vk.calls", // VK Звонки
        "com.vk.admin",
        "com.uma.musicvk", // VK Музыка
        "ru.ok.android", // Одноклассники
        "ru.mail.mailapp", // Почта Mail
        "ru.mail.cloud", // Облако Mail
        "ru.yandex.mail", // Яндекс Почта
        "ru.yandex.disk", // Яндекс Диск
        "ru.yandex.music", // Яндекс Музыка
        "ru.yandex.key", // Яндекс Ключ
        "com.yandex.iot", // Дом с Алисой
        "ru.kinopoisk", // Кинопоиск
        "ru.ivi.client", // Иви
        "ru.okko.android", // Okko
        "ru.more.play",
        "ru.rt.video.app.mobile", // Wink
        "ru.start.androidmobile", // START
        "ru.tnt_online", // PREMIER
        "ru.mts.mtstv", // KION
        "ru.rutube.app", // RUTUBE
        "com.zvooq.openplay", // Звук
        "ru.litres.android", // Литрес
        // Операторы связи и интернет
        "ru.mts.mymts", // Мой МТС
        "ru.beeline.services", // билайн
        "ru.megafon.mlk", // МегаФон
        "ru.tele2.mytele2", // T2 (Tele2)
        "ru.yota.android", // Yota
        "ru.rt.lk", // Мой Ростелеком
        "com.dart.rt",
        "ru.domru.lk", // Мой Дом.ру
        "ru.sbermobile.lk", // СберМобайл
        "ru.podryad.app", // Подряд
        "ru.vladlink.app", // Владлинк
        // Медицина и страхование
        "ru.docdoc.patient", // СберЗдоровье
        "ru.invitro.app", // Инвитро
        "ru.gemotest.app", // Гемотест
        "ru.sogaz.app", // СОГАЗ
        "ru.ingos.mobile", // Ингосстрах
        "ru.alfastrah.app", // АльфаСтрахование
        "ru.reso.app", // РЕСО
        "ru.vsk.insurance", // ВСК
        "ru.kassir.app", // Kassir.ru
        "ru.afisha.android", // Афиша
        "com.yandex.afisha",
    )

    /** Safe namespace prefixes catching rebranded/companion apps of major RU banks & gov portals. */
    private val categoryPrefixes: List<Pair<String, RussianAppCategory>> = listOf(
        "ru.sberbank." to RussianAppCategory.BANK,
        "ru.sberbankmobile" to RussianAppCategory.BANK,
        "ru.tinkoff." to RussianAppCategory.BANK,
        "ru.tbank." to RussianAppCategory.BANK,
        "ru.vtb." to RussianAppCategory.BANK,
        "ru.vtb24." to RussianAppCategory.BANK,
        "ru.alfabank." to RussianAppCategory.BANK,
        "ru.gazprombank." to RussianAppCategory.BANK,
        "ru.raiffeisen." to RussianAppCategory.BANK,
        "ru.sovcombank." to RussianAppCategory.BANK,
        "ru.sovcomcard." to RussianAppCategory.BANK,
        "ru.rshb." to RussianAppCategory.BANK,
        "ru.nspk." to RussianAppCategory.BANK,
        "ru.gosuslugi." to RussianAppCategory.GOV,
        "ru.rostel." to RussianAppCategory.GOV,
        "ru.fns." to RussianAppCategory.GOV,
        "ru.ozon." to RussianAppCategory.MARKET,
        "ru.wildberries." to RussianAppCategory.MARKET,
        "com.wildberries." to RussianAppCategory.MARKET,
        "ru.sbermobile." to RussianAppCategory.SERVICE,
    )

    /** Returns the Russian category if [packageName] should be auto-excluded from VPN, else null. */
    fun categoryOf(packageName: String): RussianAppCategory? {
        val pkg = packageName.trim()
        if (pkg.isEmpty() || pkg in neverAutoExclude) return null
        if (pkg in bankPackages) return RussianAppCategory.BANK
        if (pkg in govPackages) return RussianAppCategory.GOV
        if (pkg in marketPackages) return RussianAppCategory.MARKET
        if (pkg in servicePackages) return RussianAppCategory.SERVICE
        return categoryPrefixes.firstOrNull { (prefix, _) -> pkg.startsWith(prefix) }?.second
    }

    fun isAutoExcluded(packageName: String): Boolean = categoryOf(packageName) != null

    /**
     * Computes the exact package list to pass to Android's VpnService.Builder.
     *
     * In [AppRoutingMode.ALL_EXCEPT_SELECTED] with [autoExcludeRussianApps] enabled, every
     * installed Russian preset app (including newly installed ones!) is automatically added
     * unless the user explicitly opted it out via [russianPresetOptOut].
     */
    fun resolveEffectivePackages(
        mode: AppRoutingMode,
        manualSelected: Set<String>,
        autoExcludeRussianApps: Boolean,
        russianPresetOptOut: Set<String>,
        installedPackages: Collection<String>,
    ): Set<String> {
        if (mode != AppRoutingMode.ALL_EXCEPT_SELECTED || !autoExcludeRussianApps) {
            return manualSelected.toSet()
        }
        val autoMatched = installedPackages.asSequence()
            .filter { isAutoExcluded(it) && it !in russianPresetOptOut }
            .toSet()
        return manualSelected + autoMatched
    }
}
