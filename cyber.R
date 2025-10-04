# Libraries
library(tidyverse)
library(lubridate)
library(janitor)
library(wordcloud)
library(tm)
library(igraph)
library(tidytext)
library(topicmodels)
library(reshape2)
library(stopwords)
library(stringr)
library(tidyr)
library(purrr)

# 1) Load data 
df <- read_csv("Cyberattacks_on_Water_Systems_in_Australia.csv", show_col_types = FALSE)

# Basic info
glimpse(df)
cat("Shape:", dim(df), "\n")

# Missing values
sapply(df, function(x) sum(is.na(x))) %>% sort(decreasing = TRUE)
sapply(df, function(x) mean(is.na(x)) * 100) %>% round(2)

# 2) Normalize column names
df <- df %>% clean_names()

# Drop columns >90% missing
missing_frac <- sapply(df, function(x) mean(is.na(x)))
drop_cols <- names(missing_frac[missing_frac > 0.90])
cat("Dropping columns:", paste(drop_cols, collapse = ", "), "\n")
if (length(drop_cols) > 0) df <- df %>% select(-all_of(drop_cols))

# 3) Clean text columns
df <- df %>%
  mutate(across(where(is.character), ~na_if(trimws(.), ""))) %>%
  mutate(across(where(is.character), ~na_if(., "None"))) %>%
  mutate(across(where(is.character), ~na_if(., "nan")))

# 4) Parse date_start: EXTRACT YEAR ONLY (drop month/day even if present)
df <- df %>%
  mutate(raw_date_start = as.character(date_start) %>% str_trim()) %>%
  mutate(raw_date_start = if_else(raw_date_start == "" |
                                    tolower(raw_date_start) %in% c("na","n/a","nan"),
                                  NA_character_, raw_date_start))

df <- df %>%
  mutate(
    year_extracted = str_extract(raw_date_start, "\\d{4}"),
    year = as.integer(year_extracted),
    date_precision = case_when(
      is.na(raw_date_start) ~ NA_character_,
      str_detect(raw_date_start, "^\\d{4}$") ~ "year_only",
      str_detect(raw_date_start, "^\\d{4}[-/]\\d{1,2}([-/]\\d{1,2})?$") ~ "year_with_month_or_day",
      !is.na(year) ~ "contains_year_elsewhere",
      TRUE ~ "other"
    ),
    year_month = if_else(!is.na(year), ymd(paste0(year, "-01-01")), as.Date(NA))
  )

# ---- 4b) Remove rows with invalid future years (> 2025) ----
df <- df %>% filter(is.na(year) | year <= 2025)

cat("Parsed counts by precision (after removing >2025):\n")
print(table(df$date_precision, useNA = "ifany"))
cat("\nNon-NA year count:", sum(!is.na(df$year)), "of", nrow(df), "\n")

# 5) Split attack/asset lists (robust: returns empty lists for NA)
split_to_list <- function(x) {
  x_chr <- as.character(x)
  x_chr[is.na(x_chr)] <- ""
  x_chr <- tolower(x_chr)
  purrr::map(x_chr, ~{
    if (.x == "") return(character(0))
    parts <- str_split(.x, "[;,/|]")[[1]]
    parts <- trimws(parts)
    parts <- parts[parts != ""]
    parts
  })
}

df <- df %>%
  mutate(attack_list = split_to_list(attack_type),
         asset_list  = split_to_list(asset_type))

# explode for convenience
df_attack <- df %>% unnest_longer(attack_list) %>% mutate(attack_list = na_if(attack_list, ""))
df_asset  <- df %>% unnest_longer(asset_list)  %>% mutate(asset_list  = na_if(asset_list, ""))

# 6) Top attack & asset types
cat("\nTop attack types (head 20):\n")
print(df_attack %>% filter(!is.na(attack_list)) %>% count(attack_list, sort = TRUE) %>% head(20))
cat("\nTop asset types (head 20):\n")
print(df_asset %>% filter(!is.na(asset_list)) %>% count(asset_list, sort = TRUE) %>% head(20))

# 7) Confidence distribution
if ("confidence" %in% names(df)) {
  cat("\nConfidence distribution:\n")
  print(df %>% count(confidence, sort = TRUE))
}

# 8) Yearly plots (we only use extracted year)
# Yearly bar chart (rotated labels)
yearly_counts <- df %>% filter(!is.na(year)) %>% count(year)
p_yearly <- ggplot(yearly_counts, aes(x = factor(year), y = n)) +
  geom_col(fill = "steelblue") +
  labs(title = "Records per year (using extracted year only)", x = "Year", y = "Count") +
  theme_minimal() +
  theme(axis.text.x = element_text(angle = 90, vjust = 0.5, hjust = 1))
print(p_yearly)

# Also a line plot across years (numeric x)
if (nrow(yearly_counts) > 0) {
  p_yearline <- ggplot(yearly_counts %>% mutate(year = as.integer(year)), 
                       aes(x = year, y = n)) +
    geom_line() + geom_point() +
    scale_x_continuous(breaks = seq(min(yearly_counts$year), 
                                    max(yearly_counts$year), 
                                    by = 5)) +
    labs(title = "Records by year (line)", x = "Year", y = "Count") +
    theme_minimal() +
    theme(axis.text.x = element_text(angle = 90, vjust = 0.5, hjust = 1))
  print(p_yearline)
}

# 9) Top 10 attack types barplot
top_attacks <- df_attack %>% filter(!is.na(attack_list)) %>% count(attack_list, sort = TRUE) %>% slice_head(n = 10)
p_top_attacks <- ggplot(top_attacks, aes(x = n, y = reorder(attack_list, n))) +
  geom_col(fill = "darkorange") +
  labs(title = "Top 10 attack types", x = "Count", y = "Attack type") +
  theme_minimal()
print(p_top_attacks)

# 10) Crosstab heatmap (attack vs asset) with counts shown and scale legend
df_attack_asset <- df %>% unnest_longer(attack_list) %>% unnest_longer(asset_list) %>%
  filter(!is.na(attack_list) & !is.na(asset_list))

if (nrow(df_attack_asset) == 0) {
  message("No rows with both attack_list and asset_list to build heatmap.")
} else {
  ct <- as.data.frame(table(df_attack_asset$attack_list, df_attack_asset$asset_list), stringsAsFactors = FALSE) %>%
    rename(attack = Var1, asset = Var2, count = Freq)
  top_attacks12 <- ct %>% group_by(attack) %>% summarise(total = sum(count)) %>% arrange(desc(total)) %>% slice_head(n = 12) %>% pull(attack)
  top_assets12  <- ct %>% group_by(asset)  %>% summarise(total = sum(count)) %>% arrange(desc(total)) %>% slice_head(n = 12) %>% pull(asset)
  ct_top <- ct %>% filter(attack %in% top_attacks12 & asset %in% top_assets12)
  ct_full <- expand.grid(attack = top_attacks12, asset = top_assets12, stringsAsFactors = FALSE) %>%
    left_join(ct_top, by = c("attack", "asset")) %>%
    mutate(count = replace_na(count, 0))
  p_heat <- ggplot(ct_full, aes(x = asset, y = attack, fill = count)) +
    geom_tile(color = "white") +
    geom_text(aes(label = count), size = 3) +
    scale_fill_gradient(low = "white", high = "steelblue") +
    labs(title = "Heatmap: attack types vs asset types (counts)", x = "Asset type", y = "Attack type", fill = "Count") +
    theme_minimal() +
    theme(axis.text.x = element_text(angle = 60, hjust = 1))
  print(p_heat)
}

# 11) Word frequency + wordcloud
text_field <- if ("impact_summary" %in% names(df)) "impact_summary" else if ("extracted_text" %in% names(df)) "extracted_text" else NULL
if (is.null(text_field)) {
  message("No text field available for word analysis.")
} else {
  all_text <- df %>% pull(!!sym(text_field)) %>% na.omit() %>% tolower() %>% paste(collapse = " ")
  tokens <- unlist(str_extract_all(all_text, "\\b[a-z]{3,}\\b"))
  sw <- stopwords::stopwords("en")
  stopwords_custom <- c(sw, "water", "system")
  tokens <- tokens[!tokens %in% stopwords_custom]
  token_table <- sort(table(tokens), decreasing = TRUE)
  top_words <- head(token_table, 200)
  top30 <- head(token_table, 30)
  
  # barplot of top 30
  barplot(top30, las = 2, col = "steelblue", main = paste("Top words in", text_field), cex.names = 0.8)
  
  # Wordcloud: increase plotting margins and scale so words aren't cut off in RStudio
  op <- par(no.readonly = TRUE)
  # leave some room and ensure top margin is OK
  par(mar = c(0, 0, 2, 0))
  set.seed(123)
  wordcloud(words = names(top_words), freq = as.numeric(top_words),
            max.words = 200, random.order = FALSE, rot.per = 0.1,
            scale = c(5, 0.4),              # larger scale to avoid cropping in RStudio pane
            colors = brewer.pal(8, "Dark2"))
  par(op)
}

# 12) Severity score computation
severity_keywords <- c("shutdown"=3,"outage"=3,"contaminat"=3,"tamper"=3,"poison"=3,
                       "ransom"=3,"ransomware"=3,"breach"=2,"leak"=2,"disrupt"=2,"dos"=2,
                       "unauthoris"=2,"manipulat"=3,"sabotage"=3,"denial of service"=2)

compute_severity <- function(text) {
  if (is.na(text) || text == "") return(0L)
  t <- tolower(as.character(text))
  score <- 0L
  for (k in names(severity_keywords)) {
    if (str_detect(t, fixed(k))) score <- max(score, as.integer(severity_keywords[[k]]))
  }
  score
}

df <- df %>%
  mutate(combined_text = paste0(coalesce(impact_summary, ""), " ", coalesce(extracted_text, "")),
         severity_score = map_int(combined_text, compute_severity))

df_attack <- df %>% unnest_longer(attack_list)

# 13) Severity plots
p_sev <- df %>% count(severity_score) %>%
  ggplot(aes(x = factor(severity_score), y = n, fill = factor(severity_score))) +
  geom_col() +
  labs(title = "Severity distribution", x = "Severity", y = "Count") +
  theme_minimal()
print(p_sev)

if ("year" %in% names(df)) {
  sev_by_year <- df %>% filter(!is.na(year)) %>% count(year, severity_score) %>%
    group_by(year) %>% mutate(pct = n / sum(n))
  p_sev_year <- ggplot(sev_by_year, aes(x = factor(year), y = pct, fill = factor(severity_score))) +
    geom_col(position = "stack") +
    labs(title = "Proportion of severity by year", x = "Year", y = "Proportion") +
    theme_minimal() +
    theme(axis.text.x = element_text(angle = 90, vjust = 0.5, hjust=1))
  print(p_sev_year)
}

avg_sev <- df_attack %>% filter(!is.na(attack_list)) %>%
  group_by(attack_list) %>%
  summarise(avg_severity = mean(severity_score, na.rm = TRUE), n = n(), .groups = "drop") %>%
  arrange(desc(avg_severity)) %>% slice_head(n = 10)
p_avg_sev <- ggplot(avg_sev, aes(x = avg_severity, y = reorder(attack_list, avg_severity))) +
  geom_col(fill = "tomato") +
  labs(title = "Average severity by attack type", x = "Avg severity", y = "Attack type") +
  theme_minimal()
print(p_avg_sev)

# 14) Confidence vs severity
if ("confidence" %in% names(df)) {
  p_conf <- ggplot(df %>% filter(!is.na(confidence)), aes(x = confidence, y = severity_score)) +
    geom_boxplot() +
    labs(title = "Severity by Confidence") +
    theme(axis.text.x = element_text(angle = 45, hjust = 1))
  print(p_conf)
}

# 15) Attack trends: Top 5 attacks over time
if (nrow(df_attack %>% filter(!is.na(year), !is.na(attack_list))) > 0) {
  top5_attacks <- df_attack %>%
    filter(!is.na(year), !is.na(attack_list)) %>%
    count(year, attack_list) %>%
    group_by(attack_list) %>%
    summarise(total = sum(n), .groups = "drop") %>%
    arrange(desc(total)) %>%
    slice_head(n = 5) %>%
    pull(attack_list)
  
  attack_trends <- df_attack %>%
    filter(attack_list %in% top5_attacks, !is.na(year)) %>%
    count(year, attack_list)
  
  p_trends <- ggplot(attack_trends, aes(x = year, y = n, color = attack_list, group = attack_list)) +
    geom_line(size = 1.2) + geom_point() +
    labs(title = "Trends of top 5 attack types over time", x = "Year", y = "Count", color = "Attack") +
    theme_minimal()
  print(p_trends)
} else {
  message("Not enough data to plot attack trends over time.")
}

# 16) Asset exposure: Which assets are most attacked
df_attack_asset_safe <- df %>%
  mutate(id = row_number()) %>%
  unnest_longer(attack_list) %>%
  unnest_longer(asset_list) %>%
  filter(!is.na(attack_list) & !is.na(asset_list))

if (nrow(df_attack_asset_safe) == 0) {
  message("No attack-asset rows available to compute asset exposure.")
} else {
  asset_exposure <- df_attack_asset_safe %>%
    count(asset_list, name = "total_attacks", sort = TRUE) %>%
    slice_head(n = 15)
  
  p_assets <- ggplot(asset_exposure, aes(x = total_attacks, y = reorder(asset_list, total_attacks))) +
    geom_col(fill = "steelblue") +
    labs(title = "Top 15 assets targeted across all attack types", x = "Total attack count", y = "Asset") +
    theme_minimal()
  print(p_assets)
}

# 17) Severity vs Attack Type (boxplot)
if (nrow(df_attack %>% filter(!is.na(severity_score), !is.na(attack_list))) > 0) {
  # limit to attack types with >= 3 observations to avoid crazy boxplots
  attack_counts <- df_attack %>% filter(!is.na(attack_list)) %>% count(attack_list)
  enough <- attack_counts %>% filter(n >= 3) %>% pull(attack_list)
  
  p_sev_attack <- df_attack %>%
    filter(!is.na(severity_score), attack_list %in% enough) %>%
    ggplot(aes(x = reorder(attack_list, severity_score, FUN = median), y = severity_score)) +
    geom_boxplot(fill = "lightblue") +
    coord_flip() +
    labs(title = "Distribution of severity by attack type (attack types with >=3 obs)", x = "Attack type", y = "Severity score") +
    theme_minimal()
  print(p_sev_attack)
} else {
  message("Not enough severity data by attack type to create boxplots.")
}

# 18) Correlation heatmap between top attack types
# Build binary incidence matrix for top attack types only
top_k <- 20
top_attacks_k <- df_attack %>% 
  filter(!is.na(attack_list)) %>% 
  count(attack_list, sort = TRUE) %>% 
  slice_head(n = top_k) %>% 
  pull(attack_list)

incidence <- df %>%
  mutate(id = row_number()) %>%
  select(id, attack_list) %>%
  unnest_longer(attack_list) %>%
  filter(!is.na(attack_list), attack_list %in% top_attacks_k) %>%
  distinct(id, attack_list) %>%
  mutate(value = 1) %>%
  pivot_wider(names_from = attack_list, values_from = value, values_fill = 0)

if (ncol(incidence) <= 1) {
  message("Not enough attack types to compute correlations.")
} else {
  # ensure numeric matrix (drop id)
  mat <- incidence %>% select(-id) %>% mutate(across(everything(), as.numeric))
  cor_mat <- cor(as.matrix(mat), use = "pairwise.complete.obs")
  cor_df <- as.data.frame(as.table(cor_mat)) %>% filter(Var1 != Var2)
  
  p_corr <- ggplot(cor_df, aes(x = Var1, y = Var2, fill = Freq)) +
    geom_tile() +
    geom_text(aes(label = sprintf("%.2f", Freq)), size = 3) +  # <-- add values
    scale_fill_gradient2(low = "red", mid = "white", high = "blue", midpoint = 0, limits = c(-1,1)) +
    theme_minimal() +
    theme(axis.text.x = element_text(angle = 60, hjust = 1),
          axis.text.y = element_text(size=8)) +
    labs(title = paste0("Correlation between top ", top_k, " attack types"),
         x = "Attack type", y = "Attack type", fill = "Correlation")
  
  print(p_corr)
}

# 19) Severity by Asset type
df_with_id <- df %>% mutate(id = row_number())

df_asset_long <- df_with_id %>%
  select(id, asset_list, severity_score) %>%
  unnest_longer(asset_list) %>%
  filter(!is.na(asset_list))

if (nrow(df_asset_long) == 0) {
  message("No asset-level rows to compute severity by asset.")
} else {
  sev_by_asset <- df_asset_long %>%
    group_by(asset_list) %>%
    summarise(avg_sev = mean(severity_score, na.rm = TRUE), count = n(), .groups = "drop") %>%
    arrange(desc(avg_sev)) %>%
    slice_head(n = 12)
  
  p_sev_asset <- ggplot(sev_by_asset, aes(x = avg_sev, y = reorder(asset_list, avg_sev))) +
    geom_col(fill = "firebrick") +
    labs(title = "Average severity by asset type (top 12 by avg severity)", x = "Average severity", y = "Asset type") +
    theme_minimal()
  print(p_sev_asset)
}

# 20) Wordcloud for asset types
asset_words_tbl <- df_asset %>% 
  filter(!is.na(asset_list)) %>% 
  count(asset_list, sort = TRUE)

if (nrow(asset_words_tbl) > 0) {
  op <- par(no.readonly = TRUE)
  par(mar = c(0,0,0,0))   
  set.seed(456)
  wordcloud(
    words = asset_words_tbl$asset_list,
    freq = asset_words_tbl$n,
    max.words = 200,
    colors = brewer.pal(9, "Set1"),   
    scale = c(5, 0.8),              
    rot.per = 0.25,
    random.order = FALSE
  )
  par(op)
} else {
  message("No asset tokens to render a wordcloud.")
}

# End of script
