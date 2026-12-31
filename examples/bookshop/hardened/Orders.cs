using System.Diagnostics;
using System.Security.Cryptography;

namespace Bookshop;

public static class Orders
{
    public static void MapOrders(this WebApplication app)
    {
        var orders = app.MapGroup("/orders").RequireAuthorization();
        orders.MapGet("/", List).RequireAuthorization("Staff");
        orders.MapGet("/{id:guid}", Get);
        orders.MapGet("/search", Search).RequireAuthorization("Staff");
        orders.MapPost("/{id:guid}/label", Label).RequireAuthorization("Staff");
        app.MapGet("/reports/sales", Sales).RequireAuthorization("Staff");
    }

    private static async Task<IResult> Sales(ShopDb db) => Results.Ok(await db.Orders.SumAsync(o => o.Total));

    private static async Task<IResult> List(ShopDb db) => Results.Ok(await db.Orders.ToListAsync());

    // The owner is part of the question, so someone else's order is simply not found.
    private static async Task<IResult> Get(Guid id, User user, ShopDb db)
    {
        if (!user.Can("Orders.ViewOwn")) return Results.NotFound();
        var order = await db.Orders.FirstOrDefaultAsync(o => o.Id == id && o.CustomerId == user.Id);
        return order is null ? Results.NotFound() : Results.Ok(order);
    }

    // FromSql turns {title} into a parameter.
    private static async Task<IResult> Search(string title, ShopDb db) =>
        Results.Ok(await db.Orders.FromSql($"SELECT * FROM orders WHERE title = {title}").ToListAsync());

    private static IResult Label(Guid id, string printer)
    {
        var start = new ProcessStartInfo("lp");
        start.ArgumentList.Add("-d");
        start.ArgumentList.Add(printer);
        start.ArgumentList.Add("label.pdf");
        Process.Start(start);
        return Results.Ok();
    }

    private static byte[] Checksum(byte[] file) => SHA256.HashData(file);
}
