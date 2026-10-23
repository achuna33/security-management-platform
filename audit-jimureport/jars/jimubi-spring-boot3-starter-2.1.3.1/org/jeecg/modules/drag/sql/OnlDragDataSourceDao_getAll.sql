SELECT * FROM jimu_report_data_source jrds where
jrds.type = 'drag' AND jrds.db_type != 'FILES'
<#include "OnlDragDataSourceDao_condition.sql">
ORDER BY create_time ASC