using System.Diagnostics;
using System.Security.Cryptography;

namespace Bookshop;

public static class Orders
{
    public static void MapOrders(this WebApplication app)
    {
        // PF-CODE-010: says nothing about who may use it, so everyone may.
        app.MapGet("/reports/sales", Sales);

        // PF-CODE-011: open to everyone, and nothing else protects it.
        app.MapPost("/payments/notify", Notify).AllowAnonymous();

        var orders = app.MapGroup("/orders").RequireAuthorization();
        orders.MapGet("/", List);
        orders.MapGet("/{id:guid}", Get);
        orders.MapGet("/search", Search);
        orders.MapPost("/{id:guid}/label", Label);
    }

    private static async Task<IResult> Sales(ShopDb db) => Results.Ok(await db.Orders.SumAsync(o => o.Total));

    private static IResult Notify(string body) => Results.Ok();

    // PF-CODE-012: a customer can open this list meant for staff.
    private static async Task<IResult> List(ShopDb db) => Results.Ok(await db.Orders.ToListAsync());

    // PF-CODE-013: any id works, also that of someone else's order.
    private static async Task<IResult> Get(Guid id, ShopDb db)
    {
        var order = await db.Orders.FirstOrDefaultAsync(o => o.Id == id);
        return order is null ? Results.NotFound() : Results.Ok(order);
    }

    // PF-CODE-001: a title such as ' OR '1'='1 changes the query.
    private static async Task<IResult> Search(string title, ShopDb db) =>
        Results.Ok(await db.Orders.FromSqlRaw($"SELECT * FROM orders WHERE title = '{title}'").ToListAsync());

    // PF-CODE-002: a printer name can add options to the command.
    private static IResult Label(Guid id, string printer)
    {
        Process.Start("lp", $"-d {printer} label.pdf");
        return Results.Ok();
    }

    // PF-CODE-021: MD5 proves nothing any more.
    private static byte[] Checksum(byte[] file) => MD5.HashData(file);
}
