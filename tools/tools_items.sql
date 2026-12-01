with si as (
  select s.master_item_id, s.item_id, trim(s.supplier_name) supplier_name, s.sup_unit_price_amt, s.purchase_order_status,
         s.medistream_md, s.consignment_type, s.squad, s.ir_class, s.created_at s_created
  from zero_etl.medistream_market_item_prd s
  where s.data_type = 'SUPPLIER_ITEM' and s.squad = 'MD'
),
mi as (
  select master_item_id, item_name, standard_sale_price, enabled m_enabled
  from zero_etl.medistream_market_item_prd where data_type = 'MASTER_ITEM'
),
ov as (
  select vo.variants_id, listagg(pov.name, ' / ') within group (order by pov.name) opt_name
  from medistream_mongodb.products_variants_options vo
  join medistream_mongodb.products_options_values pov on pov.id = vo.value_id
  group by vo.variants_id
)
select si.*, mi.item_name, mi.standard_sale_price, mi.m_enabled,
       oi.group_quantity, v.id variant_id, v.price v_price, v.regular_price v_regular, v.enabled v_enabled, v.type v_type,
       ov.opt_name, (select count(*) from medistream_mongodb.products_variants_origin_items oi2 where oi2.variants_id = v.id) items_in_variant,
       p.id product_id, p.name product_name, p.enabled p_enabled, p.discontinued, p.regular_price p_regular, p.sale_price p_sale,
       p.is_promotion_enabled, p.promotion_info_discount_rate_by_level_0 promo_rate0, p.promotion_info_start_date promo_from, p.promotion_info_end_date promo_to,
       p.date_updated
from si
left join mi on mi.master_item_id = si.master_item_id
left join medistream_mongodb.products_variants_origin_items oi on oi.id = si.master_item_id
left join medistream_mongodb.products_variants v on v.id = oi.variants_id
left join ov on ov.variants_id = v.id
left join medistream_mongodb.products p on p.id = v.products_id
