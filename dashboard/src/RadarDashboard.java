import org.sqlite.SQLiteConfig;

import javax.swing.*;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import javax.swing.table.JTableHeader;
import java.awt.*;
import java.awt.datatransfer.StringSelection;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.LocalDate;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;

public class RadarDashboard {

    // radar.db sits in the main Radar folder. We look for it from where the program runs.
    static final String DB_PATH = findDatabase();

    static String findDatabase() {
        String[] places = {"../radar.db", "../radar/radar.db", "radar.db"};
        for (String place : places) {
            if (new java.io.File(place).exists()) {
                return place;
            }
        }
        return "../radar.db";
    }

    // Colors (dark theme)
    static final Color BACKGROUND = new Color(15, 23, 42);
    static final Color CARD = new Color(30, 41, 59);
    static final Color TEXT = new Color(226, 232, 240);
    static final Color MUTED = new Color(148, 163, 184);
    static final Color BLUE = new Color(56, 189, 248);
    static final Color RED = new Color(248, 113, 113);
    static final Color ORANGE = new Color(251, 191, 36);
    static final Color GREEN = new Color(74, 222, 128);
    static final Color GRAY = new Color(100, 116, 139);

    // Numbers on the cards
    static JLabel reviewNumber = bigNumber(ORANGE);
    static JLabel phishingNumber = bigNumber(RED);
    static JLabel reportedNumber = bigNumber(BLUE);
    static JLabel lastScanNumber = bigNumber(TEXT);
    static JLabel updatedLabel = new JLabel(" ");

    // Data for the panels
    static List<String> statusNames = new ArrayList<>();
    static List<Integer> statusCounts = new ArrayList<>();
    static List<String> dayNames = new ArrayList<>();
    static List<Integer> dayCounts = new ArrayList<>();
    static DefaultTableModel queueModel = new DefaultTableModel(
            new String[]{"Domain", "Entity", "First seen", "Status"}, 0) {
        @Override
        public boolean isCellEditable(int row, int column) {
            return false;
        }
    };
    static DefaultTableModel entityModel = new DefaultTableModel(new String[]{"Entity", "Leads"}, 0);

    static JPanel statusBars = new StatusBars();
    static JPanel dailyChart = new DailyChart();

    public static void main(String[] args) {
        SwingUtilities.invokeLater(RadarDashboard::showWindow);
    }

    static void showWindow() {
        JFrame frame = new JFrame("Radar Dashboard");
        frame.setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        frame.setSize(1150, 820);

        JPanel page = new JPanel(new BorderLayout(0, 16));
        page.setBackground(BACKGROUND);
        page.setBorder(BorderFactory.createEmptyBorder(20, 24, 20, 24));

        page.add(makeHeader(), BorderLayout.NORTH);

        JPanel body = new JPanel(new BorderLayout(0, 16));
        body.setOpaque(false);
        body.add(makeCards(), BorderLayout.NORTH);

        JPanel middle = new JPanel(new BorderLayout(16, 0));
        middle.setOpaque(false);
        middle.add(makeSection("Today's queue  (double-click a row to copy the domain)", makeQueueTable()),
                BorderLayout.CENTER);
        JPanel statusSection = makeSection("Domains by status", statusBars);
        statusSection.setPreferredSize(new Dimension(340, 0));
        middle.add(statusSection, BorderLayout.EAST);
        body.add(middle, BorderLayout.CENTER);

        JPanel bottom = new JPanel(new GridLayout(1, 2, 16, 0));
        bottom.setOpaque(false);
        bottom.setPreferredSize(new Dimension(0, 200));
        bottom.add(makeSection("Most targeted entities (open and confirmed leads)", makeEntityTable()));
        bottom.add(makeSection("New domains per day", dailyChart));
        body.add(bottom, BorderLayout.SOUTH);

        page.add(body, BorderLayout.CENTER);
        frame.setContentPane(page);

        loadData();
        frame.setLocationRelativeTo(null);
        frame.setVisible(true);
    }

    // ---------- Building the screen ----------

    static JPanel makeHeader() {
        JPanel header = new JPanel(new BorderLayout());
        header.setOpaque(false);

        JLabel title = new JLabel("RADAR");
        title.setFont(new Font("Segoe UI", Font.BOLD, 26));
        title.setForeground(TEXT);

        JLabel subtitle = new JLabel("Saudi phishing lookalike monitor  ·  read-only view");
        subtitle.setFont(new Font("Segoe UI", Font.PLAIN, 13));
        subtitle.setForeground(MUTED);

        JPanel titles = new JPanel(new GridLayout(2, 1));
        titles.setOpaque(false);
        titles.add(title);
        titles.add(subtitle);

        updatedLabel.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        updatedLabel.setForeground(MUTED);

        JButton refreshButton = new JButton("Refresh");
        refreshButton.setFont(new Font("Segoe UI", Font.BOLD, 13));
        refreshButton.setBackground(BLUE);
        refreshButton.setForeground(BACKGROUND);
        refreshButton.setFocusPainted(false);
        refreshButton.setBorder(BorderFactory.createEmptyBorder(8, 18, 8, 18));
        refreshButton.setCursor(new Cursor(Cursor.HAND_CURSOR));
        refreshButton.addActionListener(event -> loadData());

        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 12, 8));
        right.setOpaque(false);
        right.add(updatedLabel);
        right.add(refreshButton);

        header.add(titles, BorderLayout.WEST);
        header.add(right, BorderLayout.EAST);
        return header;
    }

    static JPanel makeCards() {
        JPanel cards = new JPanel(new GridLayout(1, 4, 16, 0));
        cards.setOpaque(false);
        cards.add(makeCard("Needs review", reviewNumber));
        cards.add(makeCard("Confirmed phishing", phishingNumber));
        cards.add(makeCard("Reported", reportedNumber));
        cards.add(makeCard("Last scan", lastScanNumber));
        return cards;
    }

    static JPanel makeCard(String name, JLabel number) {
        RoundedPanel card = new RoundedPanel(new BorderLayout());
        card.setBorder(BorderFactory.createEmptyBorder(14, 18, 14, 18));

        JLabel label = new JLabel(name);
        label.setFont(new Font("Segoe UI", Font.PLAIN, 13));
        label.setForeground(MUTED);

        card.add(label, BorderLayout.NORTH);
        card.add(number, BorderLayout.CENTER);
        return card;
    }

    static JLabel bigNumber(Color color) {
        JLabel label = new JLabel("-");
        label.setFont(new Font("Segoe UI", Font.BOLD, 34));
        label.setForeground(color);
        return label;
    }

    static JPanel makeSection(String title, JComponent content) {
        RoundedPanel section = new RoundedPanel(new BorderLayout(0, 10));
        section.setBorder(BorderFactory.createEmptyBorder(14, 18, 14, 18));

        JLabel label = new JLabel(title);
        label.setFont(new Font("Segoe UI", Font.BOLD, 14));
        label.setForeground(TEXT);

        content.setOpaque(false);
        section.add(label, BorderLayout.NORTH);
        section.add(content, BorderLayout.CENTER);
        return section;
    }

    static JComponent makeQueueTable() {
        JTable table = new JTable(queueModel);
        JScrollPane scroll = styleTable(table);
        scroll.setVerticalScrollBarPolicy(ScrollPaneConstants.VERTICAL_SCROLLBAR_AS_NEEDED);
        table.getColumnModel().getColumn(0).setPreferredWidth(300);
        table.getColumnModel().getColumn(1).setPreferredWidth(110);
        table.getColumnModel().getColumn(2).setPreferredWidth(140);
        table.getColumnModel().getColumn(3).setPreferredWidth(100);
        table.getColumnModel().getColumn(1).setCellRenderer(arabicCells());
        table.getColumnModel().getColumn(3).setCellRenderer(new StatusCell());

        table.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent event) {
                int row = table.getSelectedRow();
                if (event.getClickCount() == 2 && row >= 0) {
                    String domain = (String) queueModel.getValueAt(row, 0);
                    Toolkit.getDefaultToolkit().getSystemClipboard()
                            .setContents(new StringSelection(domain), null);
                    updatedLabel.setText("Copied: " + domain);
                }
            }
        });
        return scroll;
    }

    static JComponent makeEntityTable() {
        JTable table = new JTable(entityModel);
        JScrollPane scroll = styleTable(table);
        table.getColumnModel().getColumn(0).setCellRenderer(arabicCells());
        table.getColumnModel().getColumn(1).setMaxWidth(70);
        DefaultTableCellRenderer numbers = new DefaultTableCellRenderer();
        numbers.setHorizontalAlignment(SwingConstants.CENTER);
        table.getColumnModel().getColumn(1).setCellRenderer(numbers);
        return scroll;
    }

    // Arabic names: right-to-left and right-aligned.
    static DefaultTableCellRenderer arabicCells() {
        DefaultTableCellRenderer cells = new DefaultTableCellRenderer();
        cells.setHorizontalAlignment(SwingConstants.RIGHT);
        cells.setComponentOrientation(ComponentOrientation.RIGHT_TO_LEFT);
        return cells;
    }

    // Shows the status word in its color.
    static class StatusCell extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable table, Object value, boolean selected,
                                                       boolean focused, int row, int column) {
            Component cell = super.getTableCellRendererComponent(table, value, selected, focused, row, column);
            cell.setForeground(colorFor(String.valueOf(value)));
            return cell;
        }
    }

    static JScrollPane styleTable(JTable table) {
        table.setBackground(CARD);
        table.setForeground(TEXT);
        table.setFont(new Font("Segoe UI", Font.PLAIN, 13));
        table.setRowHeight(26);
        table.setShowGrid(false);
        table.setIntercellSpacing(new Dimension(0, 0));
        table.setSelectionBackground(new Color(51, 65, 85));
        table.setSelectionForeground(TEXT);
        table.setFillsViewportHeight(true);

        DefaultTableCellRenderer headerLook = new DefaultTableCellRenderer();
        headerLook.setBackground(CARD);
        headerLook.setForeground(MUTED);
        headerLook.setFont(new Font("Segoe UI", Font.BOLD, 12));
        headerLook.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, new Color(51, 65, 85)));
        JTableHeader header = table.getTableHeader();
        header.setDefaultRenderer(headerLook);
        header.setBorder(BorderFactory.createEmptyBorder());

        JScrollPane scroll = new JScrollPane(table);
        scroll.setVerticalScrollBarPolicy(ScrollPaneConstants.VERTICAL_SCROLLBAR_NEVER);
        scroll.setBorder(BorderFactory.createEmptyBorder());
        scroll.getViewport().setBackground(CARD);
        return scroll;
    }

    // ---------- Reading radar.db (read-only) ----------

    static Connection openReadOnly() throws SQLException {
        SQLiteConfig config = new SQLiteConfig();
        config.setReadOnly(true);
        return DriverManager.getConnection("jdbc:sqlite:" + DB_PATH, config.toProperties());
    }

    static void loadData() {
        try (Connection connection = openReadOnly();
             Statement statement = connection.createStatement()) {

            ResultSet totals = statement.executeQuery("""
                    SELECT SUM(CASE WHEN status IN ('needs_review', 'unknown') THEN 1 ELSE 0 END),
                           SUM(CASE WHEN status = 'phishing' THEN 1 ELSE 0 END),
                           SUM(CASE WHEN status = 'reported' THEN 1 ELSE 0 END)
                    FROM domains
                    """);
            reviewNumber.setText(String.valueOf(totals.getInt(1)));
            phishingNumber.setText(String.valueOf(totals.getInt(2)));
            reportedNumber.setText(String.valueOf(totals.getInt(3)));

            ResultSet lastRun = statement.executeQuery("SELECT MAX(run_at) FROM runs");
            String lastScan = lastRun.getString(1);
            lastScanNumber.setText(lastScan == null ? "never" : lastScan.substring(5));

            ResultSet queue = statement.executeQuery("""
                    SELECT domain, entities, first_seen, status
                    FROM domains
                    WHERE status IN ('needs_review', 'unknown')
                    ORDER BY first_seen DESC
                    LIMIT 100
                    """);
            queueModel.setRowCount(0);
            while (queue.next()) {
                queueModel.addRow(new Object[]{queue.getString(1), queue.getString(2),
                        queue.getString(3), queue.getString(4)});
            }

            readPairs(statement.executeQuery("""
                    SELECT status, COUNT(*)
                    FROM domains
                    GROUP BY status
                    """), statusNames, statusCounts);

            ResultSet entities = statement.executeQuery("""
                    SELECT entities, COUNT(*)
                    FROM domains
                    WHERE status IN ('phishing', 'reported', 'needs_review', 'unknown', 'blocked')
                    GROUP BY entities
                    ORDER BY COUNT(*) DESC
                    LIMIT 10
                    """);
            entityModel.setRowCount(0);
            while (entities.next()) {
                entityModel.addRow(new Object[]{entities.getString(1), entities.getInt(2)});
            }

            readPairs(statement.executeQuery("""
                    SELECT day, total FROM (
                        SELECT substr(first_seen, 1, 10) AS day, COUNT(*) AS total
                        FROM domains
                        GROUP BY day
                        ORDER BY day DESC
                        LIMIT 14
                    ) ORDER BY day
                    """), dayNames, dayCounts);

            updatedLabel.setText("Updated " + LocalDate.now() + " "
                    + LocalTime.now().format(DateTimeFormatter.ofPattern("HH:mm")));

        } catch (SQLException error) {
            updatedLabel.setText("Could not read radar.db: " + error.getMessage());
        }
        statusBars.repaint();
        dailyChart.repaint();
    }

    static void readPairs(ResultSet rows, List<String> names, List<Integer> counts) throws SQLException {
        names.clear();
        counts.clear();
        while (rows.next()) {
            names.add(rows.getString(1));
            counts.add(rows.getInt(2));
        }
    }

    static Color colorFor(String status) {
        return switch (status) {
            case "phishing" -> RED;
            case "reported" -> BLUE;
            case "needs_review", "unknown" -> ORANGE;
            case "blocked" -> new Color(192, 132, 252);
            case "safe" -> GREEN;
            default -> GRAY;
        };
    }

    // ---------- Custom drawing ----------

    // A panel with rounded corners, used for cards and sections.
    static class RoundedPanel extends JPanel {
        RoundedPanel(LayoutManager layout) {
            super(layout);
            setOpaque(false);
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setColor(CARD);
            g2.fillRoundRect(0, 0, getWidth(), getHeight(), 18, 18);
            g2.dispose();
            super.paintComponent(g);
        }
    }

    // The statuses in three groups, most serious first.
    static final String[][] GROUPS = {
            {"Act now", "phishing", "needs_review", "unknown"},
            {"Watch", "reported", "blocked"},
            {"Noise", "parked", "other_brand", "dead", "not_saudi", "safe"}
    };

    static int countOf(String status) {
        int index = statusNames.indexOf(status);
        return index < 0 ? 0 : statusCounts.get(index);
    }

    // One horizontal bar per status, grouped by what to do with it.
    static class StatusBars extends JPanel {
        @Override
        protected void paintComponent(Graphics g) {
            super.paintComponent(g);
            Graphics2D g2 = (Graphics2D) g;
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);

            int max = 1;
            for (int count : statusCounts) {
                max = Math.max(max, count);
            }

            int labelWidth = 105;
            int numberWidth = 45;
            int barSpace = getWidth() - labelWidth - numberWidth;
            int rowHeight = 20;
            int y = 0;

            for (String[] group : GROUPS) {
                g2.setFont(new Font("Segoe UI", Font.BOLD, 12));
                g2.setColor(TEXT);
                g2.drawString(group[0], 0, y + 15);
                y += rowHeight;

                g2.setFont(new Font("Segoe UI", Font.PLAIN, 13));
                for (int i = 1; i < group.length; i++) {
                    String status = group[i];
                    int count = countOf(status);
                    int barWidth = Math.max(4, count * barSpace / max);

                    g2.setColor(MUTED);
                    g2.drawString(status, 10, y + rowHeight - 7);
                    g2.setColor(colorFor(status));
                    g2.fillRoundRect(labelWidth, y + 6, barWidth, rowHeight - 11, 8, 8);
                    g2.setColor(TEXT);
                    g2.drawString(String.valueOf(count), labelWidth + barWidth + 8, y + rowHeight - 7);
                    y += rowHeight;
                }
                y += 6;
            }
        }
    }

    // One vertical bar per day, oldest on the left.
    static class DailyChart extends JPanel {
        @Override
        protected void paintComponent(Graphics g) {
            super.paintComponent(g);
            Graphics2D g2 = (Graphics2D) g;
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setFont(new Font("Segoe UI", Font.PLAIN, 12));

            int days = dayNames.size();
            if (days == 0) {
                return;
            }
            int max = 1;
            for (int count : dayCounts) {
                max = Math.max(max, count);
            }

            int bottom = getHeight() - 20;
            int chartHeight = bottom - 20;
            int slot = Math.min(95, getWidth() / days);

            for (int i = 0; i < days; i++) {
                int count = dayCounts.get(i);
                int barHeight = count * chartHeight / max;
                int x = i * slot + 10;
                int barWidth = slot - 20;

                g2.setColor(BLUE);
                g2.fillRoundRect(x, bottom - barHeight, barWidth, barHeight, 8, 8);
                g2.setColor(TEXT);
                g2.drawString(String.valueOf(count), x, bottom - barHeight - 5);
                g2.setColor(MUTED);
                String day = dayNames.get(i);
                String label = day.substring(5);
                if (day.equals(LocalDate.now().toString())) {
                    label += " (so far)";
                }
                g2.drawString(label, x, bottom + 15);
            }
        }
    }
}
